package dev.tessera.iam.adapter.persistence.tenancy;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.HexFormat;
import java.util.UUID;
import java.util.stream.StreamSupport;

/**
 * The operator's declaration of a tenant's security profile and of a client's sender constraint,
 * user audiences, resource identifier and {@code grants_valid_after} (ADR-IAM-009 D5), parsed and
 * checked for its shape. Which values are allowed is decided by {@link SecurityDeclarationPlanner}.
 *
 * <p>A JSON file the operator owns, named by {@code iam.security.declaration-file}:
 * <pre>{"revision": 4,
 *  "tenants": [{"tenant": "&lt;uuid&gt;", "profile": "standard"}],
 *  "clients": [{"tenant": "&lt;uuid&gt;", "baseline": "&lt;uuid&gt;", "client_id": "web",
 *               "sender_constraint": "dpop", "user_audiences": ["https://api.example.com"],
 *               "resource_identifier": null, "grants_valid_after": "2026-12-09T08:00:00Z"}]}</pre>
 * {@code tenant} defaults to the fixed tenant of a single-tenant deployment and {@code baseline} to
 * the zero baseline. Only a stated field writes: an absent field leaves the stored value, an
 * explicit {@code null} clears {@code resource_identifier} and {@code grants_valid_after}, and a list
 * is emptied only by stating it empty. A field this class does not know is an error, so a typo never
 * half-applies.
 *
 * @param revision the number the operator raises with each change; a lower one than the stored one writes nothing
 * @param tenants  the tenants whose profile is declared
 * @param clients  the clients whose columns are declared
 */
record SecurityDeclaration(long revision, List<TenantEntry> tenants, List<ClientEntry> clients) {

    private static final UUID ZERO = new UUID(0L, 0L);
    private static final Set<String> ROOT_FIELDS = Set.of("revision", "tenants", "clients");
    private static final Set<String> TENANT_FIELDS = Set.of("tenant", "profile");
    private static final Set<String> CLIENT_FIELDS = Set.of("tenant", "baseline", "client_id",
            "sender_constraint", "user_audiences", "resource_identifier", "grants_valid_after");

    /** A column the declaration may state: whether it was stated, and the value (possibly {@code null}). */
    record Stated<T>(boolean stated, T value) {

        static <T> Stated<T> absent() {
            return new Stated<>(false, null);
        }

        static <T> Stated<T> of(T value) {
            return new Stated<>(true, value);
        }
    }

    /** One tenant's declared profile. */
    record TenantEntry(UUID tenant, SecurityProfile profile) {
    }

    /** One client's declared columns, keyed by tenant, baseline and client id. */
    record ClientEntry(
            UUID tenant, UUID baseline, String clientId,
            Stated<SenderConstraint> senderConstraint,
            Stated<List<String>> userAudiences,
            Stated<String> resourceIdentifier,
            Stated<Instant> grantsValidAfter) {

        String describe() {
            return "client " + clientId + " (tenant " + tenant + ", baseline " + baseline + ")";
        }
    }

    /**
     * Parses and checks a declaration.
     *
     * @throws IllegalStateException on any malformed or unknown field, naming it by position
     */
    static SecurityDeclaration parse(String json, Optional<UUID> fixedTenant) {
        JsonNode root;
        try {
            root = new ObjectMapper()
                    .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                    .readerFor(JsonNode.class)
                    .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(json);
        } catch (IOException e) {
            throw new IllegalStateException("security declaration: not valid JSON", e);
        }
        if (root == null || !root.isObject()) {
            throw new IllegalStateException("security declaration: expected a JSON object");
        }
        String where = "security declaration";
        onlyKnown(root, ROOT_FIELDS, where);
        JsonNode revision = root.get("revision");
        if (revision == null || !revision.isIntegralNumber() || !revision.canConvertToLong()
                || revision.asLong() < 0) {
            throw new IllegalStateException(where + ": revision must be a non-negative integer that fits a long");
        }
        List<TenantEntry> tenants = array(root, "tenants", where).stream()
                .map(node -> tenantEntry(node, where + ": tenants[" + indexOf(root.get("tenants"), node) + "]"))
                .toList();
        List<ClientEntry> clients = array(root, "clients", where).stream()
                .map(node -> clientEntry(node, where + ": clients[" + indexOf(root.get("clients"), node) + "]",
                        fixedTenant))
                .toList();
        requireDistinct(tenants.stream().map(TenantEntry::tenant).toList(), where + ": a tenant is declared twice");
        requireDistinct(clients.stream().map(c -> List.of(c.tenant(), c.baseline(), c.clientId())).toList(),
                where + ": a client is declared twice");
        return new SecurityDeclaration(revision.asLong(), tenants, clients);
    }

    /**
     * A digest of what was declared, independent of whitespace and of the order of fields in the
     * file: the same revision with a different digest is refused, so two files cannot alternate
     * under one number.
     */
    String digest() {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    private static List<JsonNode> array(JsonNode root, String field, String where) {
        JsonNode node = root.get(field);
        if (node == null) {
            return List.of();
        }
        if (!node.isArray()) {
            throw new IllegalStateException(where + ": " + field + " must be an array");
        }
        return StreamSupport.stream(node.spliterator(), false).toList();
    }

    private static int indexOf(JsonNode array, JsonNode element) {
        for (int i = 0; i < array.size(); i++) {
            if (array.get(i) == element) {
                return i;
            }
        }
        return -1;
    }

    private static TenantEntry tenantEntry(JsonNode node, String where) {
        requireObject(node, where);
        onlyKnown(node, TENANT_FIELDS, where);
        UUID tenant = uuid(text(node, "tenant", where).orElseThrow(
                () -> new IllegalStateException(where + " names no tenant")), where + ".tenant");
        String profile = text(node, "profile", where).orElseThrow(
                () -> new IllegalStateException(where + " names no profile"));
        try {
            return new TenantEntry(tenant, SecurityProfile.fromWireName(profile));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(where + ".profile is not a known profile: " + profile, e);
        }
    }

    private static ClientEntry clientEntry(JsonNode node, String where, Optional<UUID> fixedTenant) {
        requireObject(node, where);
        onlyKnown(node, CLIENT_FIELDS, where);
        UUID tenant = text(node, "tenant", where).map(v -> uuid(v, where + ".tenant")).or(() -> fixedTenant)
                .orElseThrow(() -> new IllegalStateException(
                        where + " names no tenant, and no fixed tenant is configured"));
        UUID baseline = text(node, "baseline", where).map(v -> uuid(v, where + ".baseline")).orElse(ZERO);
        String clientId = text(node, "client_id", where).filter(v -> !v.isBlank()).orElseThrow(
                () -> new IllegalStateException(where + " names no client_id"));
        Stated<SenderConstraint> mode =
                stated(node, "sender_constraint", where, v -> sender(v, where + ".sender_constraint"));
        if (mode.stated() && mode.value() == null) {
            throw new IllegalStateException(where + ".sender_constraint cannot be cleared: it is required");
        }
        return new ClientEntry(tenant, baseline, clientId, mode,
                audiences(node, where),
                stated(node, "resource_identifier", where, v -> v),
                stated(node, "grants_valid_after", where, v -> instant(v, where + ".grants_valid_after")));
    }

    private static Stated<List<String>> audiences(JsonNode node, String where) {
        if (!node.has("user_audiences")) {
            return Stated.absent();
        }
        JsonNode list = node.get("user_audiences");
        if (list == null || !list.isArray()) {
            throw new IllegalStateException(where + ".user_audiences must be an array of strings");
        }
        Set<String> values = new LinkedHashSet<>();
        List<String> ordered = new ArrayList<>();
        list.forEach(item -> {
            if (!item.isTextual()) {
                throw new IllegalStateException(where + ".user_audiences must be an array of strings");
            }
            if (values.add(item.asText())) {
                ordered.add(item.asText());
            }
        });
        return Stated.of(List.copyOf(ordered));
    }

    private static <T> Stated<T> stated(
            JsonNode node, String field, String where, java.util.function.Function<String, T> parse) {
        if (!node.has(field)) {
            return Stated.absent();
        }
        return Stated.of(text(node, field, where).map(parse).orElse(null));
    }

    private static Optional<String> text(JsonNode node, String field, String where) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return Optional.empty();
        }
        if (!value.isTextual()) {
            throw new IllegalStateException(where + "." + field + " is not a string");
        }
        return Optional.of(value.asText());
    }

    private static SenderConstraint sender(String value, String where) {
        try {
            return SenderConstraint.fromWireName(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(where + " must be dpop, mtls or none, got: " + value, e);
        }
    }

    private static Instant instant(String value, String where) {
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            throw new IllegalStateException(where + " is not an ISO-8601 instant", e);
        }
    }

    private static UUID uuid(String value, String where) {
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(where + " is not a UUID", e);
        }
    }

    private static void requireObject(JsonNode node, String where) {
        if (node == null || !node.isObject()) {
            throw new IllegalStateException(where + " is not an object");
        }
    }

    private static void onlyKnown(JsonNode node, Set<String> known, String where) {
        node.fieldNames().forEachRemaining(name -> {
            if (!known.contains(name)) {
                throw new IllegalStateException(where + " has an unknown field: " + name);
            }
        });
    }

    private static void requireDistinct(List<?> keys, String message) {
        if (keys.stream().distinct().count() != keys.size()) {
            throw new IllegalStateException(message);
        }
    }
}
