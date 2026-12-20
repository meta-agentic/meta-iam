package dev.tessera.iam.adapter.persistence.tenancy;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.tessera.iam.domain.client.ClientAuthMethod;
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
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.HexFormat;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.StreamSupport;

/**
 * The operator's declaration of a tenant's security profile and scope catalogue, and of a client's sender constraint,
 * user audiences, resource identifier and {@code grants_valid_after} (ADR-IAM-009 D5), and of the
 * registration of a client it creates, parsed and checked for its shape. Which values are allowed is
 * decided by {@link SecurityDeclarationPlanner}.
 *
 * <p>A JSON file the operator owns, named by {@code iam.security.declaration-file}:
 * <pre>{"revision": 4,
 *  "tenants": [{"tenant": "&lt;uuid&gt;", "profile": "standard", "scopes": ["openid", "orders.read"]}],
 *  "clients": [{"tenant": "&lt;uuid&gt;", "baseline": "&lt;uuid&gt;", "client_id": "web",
 *               "sender_constraint": "dpop", "user_audiences": ["https://api.example.com"],
 *               "resource_identifier": null, "grants_valid_after": "2026-12-09T08:00:00Z"},
 *              {"tenant": "&lt;uuid&gt;", "client_id": "gateway", "sender_constraint": "dpop",
 *               "auth_method": "workload_identity", "grants": ["client_credentials"],
 *               "scopes": ["orders.read"], "audiences": ["https://orders.example"],
 *               "assertion_issuer": "https://issuer.example", "assertion_subject": "gateway"}]}</pre>
 * A tenant entry may state {@code "scopes": ["openid", ...]}, the realm's scope catalogue, or
 * {@code "scopes": null} to declare none.
 * {@code tenant} defaults to the fixed tenant of a single-tenant deployment and {@code baseline} to
 * the zero baseline. Only a stated field writes: an absent field leaves the stored value, an
 * explicit {@code null} clears {@code resource_identifier} and {@code grants_valid_after}, and a list
 * is emptied only by stating it empty. A field this class does not know is an error, so a typo never
 * half-applies.
 *
 * <p>The registration fields ({@code auth_method}, {@code grants}, {@code scopes}, {@code audiences},
 * {@code assertion_issuer}, {@code assertion_subject} and {@code jwks}) describe a client the
 * declaration creates when it does not exist; on a client that exists they are only compared, never
 * written. A secret is never declared: a field that would carry one is refused by its name, and its
 * value is never echoed.
 *
 * @param revision the number the operator raises with each change; a lower one than the stored one writes nothing
 * @param tenants  the tenants whose profile is declared
 * @param clients  the clients whose columns are declared
 */
record SecurityDeclaration(long revision, List<TenantEntry> tenants, List<ClientEntry> clients) {

    private static final UUID ZERO = new UUID(0L, 0L);
    private static final Set<String> ROOT_FIELDS = Set.of("revision", "tenants", "clients");
    private static final Set<String> TENANT_FIELDS = Set.of("tenant", "profile", "scopes");
    private static final Set<String> CLIENT_FIELDS = Set.of("tenant", "baseline", "client_id",
            "sender_constraint", "user_audiences", "resource_identifier", "grants_valid_after",
            "auth_method", "grants", "scopes", "audiences", "assertion_issuer", "assertion_subject", "jwks");
    /** Names under which a secret could be declared; each is refused, so a secret never reaches the planner. */
    private static final Set<String> SECRET_FIELDS = Set.of("secret", "client_secret", "secret_hash", "password");

    /** A column the declaration may state: whether it was stated, and the value (possibly {@code null}). */
    record Stated<T>(boolean stated, T value) {

        static <T> Stated<T> absent() {
            return new Stated<>(false, null);
        }

        static <T> Stated<T> of(T value) {
            return new Stated<>(true, value);
        }
    }

    /**
     * One tenant's declared profile and, when stated, its scope catalogue: a list of scope values, or
     * {@code null} to declare none (the realm then publishes the server-wide default).
     */
    record TenantEntry(UUID tenant, SecurityProfile profile, Stated<List<String>> scopes) {

        /** An entry that declares the profile alone. */
        TenantEntry(UUID tenant, SecurityProfile profile) {
            this(tenant, profile, Stated.absent());
        }

        /**
         * The text the declaration's digest is taken over. An entry that states no catalogue reads as it
         * did before a declaration could state one, so the digest stored for a file still matches that
         * file after an upgrade.
         */
        @Override
        public String toString() {
            String base = "TenantEntry[tenant=" + tenant + ", profile=" + profile;
            return scopes.stated() ? base + ", scopes=" + scopes + "]" : base + "]";
        }
    }

    /**
     * The registration of a client the declaration creates: how it authenticates, its grants, and
     * what {@code client_credentials} gives it. Never a secret. {@code jwks} is the declared JWK Set
     * as canonical JSON (members sorted), so its digest does not depend on the file's formatting.
     */
    record Registration(
            Stated<ClientAuthMethod> authMethod,
            Stated<List<String>> grants,
            Stated<List<String>> scopes,
            Stated<List<String>> audiences,
            Stated<String> assertionIssuer,
            Stated<String> assertionSubject,
            Stated<String> jwks) {

        /** A client entry that registers nothing: it only updates a client that exists. */
        static final Registration NONE = new Registration(Stated.absent(), Stated.absent(), Stated.absent(),
                Stated.absent(), Stated.absent(), Stated.absent(), Stated.absent());

        boolean isEmpty() {
            return equals(NONE);
        }
    }

    /** One client's declared columns, keyed by tenant, baseline and client id, and what creates it. */
    record ClientEntry(
            UUID tenant, UUID baseline, String clientId,
            Stated<SenderConstraint> senderConstraint,
            Stated<List<String>> userAudiences,
            Stated<String> resourceIdentifier,
            Stated<Instant> grantsValidAfter,
            Registration registration) {

        /** An entry that only updates a client that exists. */
        ClientEntry(UUID tenant, UUID baseline, String clientId, Stated<SenderConstraint> senderConstraint,
                Stated<List<String>> userAudiences, Stated<String> resourceIdentifier,
                Stated<Instant> grantsValidAfter) {
            this(tenant, baseline, clientId, senderConstraint, userAudiences, resourceIdentifier, grantsValidAfter,
                    Registration.NONE);
        }

        String describe() {
            return "client " + clientId + " (tenant " + tenant + ", baseline " + baseline + ")";
        }

        /**
         * The text the declaration's digest is taken over. An entry that registers nothing reads as it
         * did before a declaration could create a client, so the digest stored for a file still matches
         * that file after an upgrade, and its revision is not refused as different content.
         */
        @Override
        public String toString() {
            String updates = "ClientEntry[tenant=" + tenant + ", baseline=" + baseline + ", clientId=" + clientId
                    + ", senderConstraint=" + senderConstraint + ", userAudiences=" + userAudiences
                    + ", resourceIdentifier=" + resourceIdentifier + ", grantsValidAfter=" + grantsValidAfter;
            return registration.isEmpty() ? updates + "]" : updates + ", registration=" + registration + "]";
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
        requireDistinct(clients.stream()
                        .filter(c -> c.registration().assertionIssuer().value() != null
                                && c.registration().assertionSubject().value() != null)
                        .map(c -> List.of(c.registration().assertionIssuer().value(),
                                c.registration().assertionSubject().value()))
                        .toList(),
                where + ": one workload identity (assertion_issuer and assertion_subject) is declared for two clients");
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
        SecurityProfile known;
        try {
            known = SecurityProfile.fromWireName(profile);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(where + ".profile is not a known profile: " + profile, e);
        }
        Stated<List<String>> scopes = node.has("scopes") && node.get("scopes").isNull()
                ? Stated.of(null) : list(node, "scopes", where);
        return new TenantEntry(tenant, known, scopes);
    }

    private static ClientEntry clientEntry(JsonNode node, String where, Optional<UUID> fixedTenant) {
        requireObject(node, where);
        node.fieldNames().forEachRemaining(name -> {
            if (SECRET_FIELDS.contains(name)) {
                throw new IllegalStateException(where + " declares a secret (" + name + "): a secret is never "
                        + "declared; a created client authenticates by a key set or a workload identity");
            }
        });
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
                list(node, "user_audiences", where),
                stated(node, "resource_identifier", where, v -> v),
                stated(node, "grants_valid_after", where, v -> instant(v, where + ".grants_valid_after")),
                registration(node, where));
    }

    private static Registration registration(JsonNode node, String where) {
        return new Registration(
                stated(node, "auth_method", where, v -> authMethod(v, where + ".auth_method")),
                list(node, "grants", where),
                list(node, "scopes", where),
                list(node, "audiences", where),
                stated(node, "assertion_issuer", where, v -> v),
                stated(node, "assertion_subject", where, v -> v),
                jwks(node, where));
    }

    /** A JSON array of strings, a repeated value counted once, in the order first given. */
    private static Stated<List<String>> list(JsonNode node, String field, String where) {
        if (!node.has(field)) {
            return Stated.absent();
        }
        JsonNode list = node.get(field);
        if (list == null || !list.isArray()) {
            throw new IllegalStateException(where + "." + field + " must be an array of strings");
        }
        Set<String> values = new LinkedHashSet<>();
        List<String> ordered = new ArrayList<>();
        list.forEach(item -> {
            if (!item.isTextual()) {
                throw new IllegalStateException(where + "." + field + " must be an array of strings");
            }
            if (values.add(item.asText())) {
                ordered.add(item.asText());
            }
        });
        return Stated.of(List.copyOf(ordered));
    }

    /** The declared key set, as canonical JSON; what it holds is checked by the planner. */
    private static Stated<String> jwks(JsonNode node, String where) {
        if (!node.has("jwks")) {
            return Stated.absent();
        }
        JsonNode jwks = node.get("jwks");
        if (jwks == null || jwks.isNull()) {
            return Stated.of(null);
        }
        if (!jwks.isObject()) {
            throw new IllegalStateException(where + ".jwks must be a JWK Set object");
        }
        return Stated.of(canonical(jwks).toString());
    }

    /** The same JSON with every object's members sorted by name, so two equal key sets print the same. */
    static JsonNode canonical(JsonNode node) {
        if (node.isObject()) {
            ObjectNode sorted = JsonNodeFactory.instance.objectNode();
            Set<String> names = new TreeSet<>();
            node.fieldNames().forEachRemaining(names::add);
            names.forEach(name -> sorted.set(name, canonical(node.get(name))));
            return sorted;
        }
        if (node.isArray()) {
            ArrayNode array = JsonNodeFactory.instance.arrayNode();
            node.forEach(item -> array.add(canonical(item)));
            return array;
        }
        return node;
    }

    /**
     * An authentication method by its lower-case name ({@code private_key_jwt},
     * {@code workload_identity}, ...). Which of them a created client may have is the planner's refusal.
     */
    private static ClientAuthMethod authMethod(String value, String where) {
        for (ClientAuthMethod method : ClientAuthMethod.values()) {
            if (method.name().toLowerCase(Locale.ROOT).equals(value)) {
                return method;
            }
        }
        throw new IllegalStateException(where + " is not a known authentication method: " + value);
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
