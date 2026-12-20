package dev.tessera.iam.adapter.persistence.tenancy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.ClientEntry;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.Registration;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.Stated;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.TenantEntry;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ResourceIndicators;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;

/**
 * Decides what an operator's {@link SecurityDeclaration} writes (ADR-IAM-009 D5), against what is
 * stored, without writing anything: it returns the changes to make and the events to log, or throws
 * so startup fails. Every refusal of the write path is here, so a refused value fails startup before
 * any row changes.
 *
 * <p>A lower revision than the stored one plans nothing. A column is written only when its stated
 * value differs from the stored one.
 *
 * <p>A declared client that does not exist is created when its entry states a registration (ADR-IAM-009
 * D5, "Creating a client"): a confidential client in a registered tenant, for {@code client_credentials},
 * authenticating by {@code private_key_jwt} with its declared key set or by {@code workload_identity}
 * with its declared issuer and subject, never by a secret, with a sender constraint the declaration
 * chose. The same refusals apply as to an update. One that does not exist and states no registration
 * is a warning and writes nothing, so a declaration can name a client that first boot creates later.
 * A declared client that exists is updated only in the columns above: a registration value stated
 * for it must equal the stored one, or startup fails, because the declaration never replaces a client.
 *
 * <p>A tenant entry may declare the realm's scope catalogue (ADR-IAM-010, "A realm's scope
 * catalogue"): RFC 6749 §3.3 scope tokens, {@code openid} among them. A client scope must lie within
 * its realm's catalogue, as RFC 7591 §3.2.2 refuses client metadata the server does not accept: a
 * created client's scopes outside it fail startup, and so does a catalogue that would leave out a
 * scope a client of the realm already holds, in {@code allowed_scopes} or {@code user_scopes}, so a
 * client's scope is never orphaned silently.
 */
final class SecurityDeclarationPlanner {

    private SecurityDeclarationPlanner() {
    }

    /**
     * What the deployment states, the same for every tenant it serves.
     *
     * @param minimum              {@code iam.security.minimum-profile}
     * @param allowUnboundClients  {@code iam.security.allow-unbound-clients}
     * @param certificatesBelieved whether a client certificate is believed (the trust switch is on
     *                             and the deployment is not single-tenant)
     * @param issuer               the issuer, which is never an audience; blank for none to compare
     * @param offered              the installation's scope set ({@code iam.oidc.scopes-offered}), which
     *                             a realm's catalogue only narrows; {@link ScopeCatalogue#NOT_DECLARED}
     *                             when not configured
     */
    record Policy(SecurityProfile minimum, boolean allowUnboundClients, boolean certificatesBelieved, String issuer,
            ScopeCatalogue offered) {

        /** A deployment with no installation scope set configured. */
        Policy(SecurityProfile minimum, boolean allowUnboundClients, boolean certificatesBelieved, String issuer) {
            this(minimum, allowUnboundClients, certificatesBelieved, issuer, ScopeCatalogue.NOT_DECLARED);
        }
    }

    /** What is stored: the registry, the clients and the revision last applied. */
    interface Store {

        /** The revision applied last and a digest of its content ({@code null} while none is applied). */
        Applied applied();

        Optional<SecurityProfile> profile(UUID tenant);

        /** The tenant's stored scope catalogue; {@link ScopeCatalogue#NOT_DECLARED} for none or no tenant. */
        ScopeCatalogue catalogue(UUID tenant);

        /** Every scope a client of the tenant holds, in any baseline, for the user or for itself. */
        List<HeldScope> heldScopes(UUID tenant);

        Optional<StoredClient> client(UUID tenant, UUID baseline, String clientId);
    }

    /** A scope a stored client holds: in {@code allowed_scopes} or in {@code user_scopes}. */
    record HeldScope(UUID baseline, String clientId, String scope) {
    }

    /** @param revision the highest revision applied (0 before any); @param digest its content digest, or {@code null} */
    record Applied(long revision, String digest) {
    }

    /** The grants a created client may be registered for: what the declaration can configure completely. */
    private static final Set<String> DECLARABLE_GRANTS = Set.of("client_credentials");

    /** Members of a JWK that carry private or symmetric key material (RFC 7518 §6.2.2, §6.3.2, §6.4.1). */
    private static final Set<String> PRIVATE_KEY_MEMBERS = Set.of("d", "p", "q", "dp", "dq", "qi", "oth", "k");

    /** The bounds the database's {@code CHECK} constraints set (V9, V10). */
    private static final int MAX_JWKS_BYTES = 16384;
    private static final int MAX_JWKS_KEYS = 10;
    private static final int MAX_ASSERTION_LENGTH = 512;

    /** The columns of a stored client the declaration reads. */
    record StoredClient(
            boolean publicClient, ClientAuthMethod authMethod, SenderConstraint senderConstraint,
            List<String> userAudiences, String resourceIdentifier, Instant grantsValidAfter,
            Registered registered) {
    }

    /**
     * The registration of a stored client, compared with a registration the declaration states for it.
     * {@code jwks} is the stored JSON text; lists are empty when none is stored.
     */
    record Registered(
            List<String> grants, List<String> scopes, List<String> audiences,
            String assertionIssuer, String assertionSubject, String jwks) {
    }

    /**
     * A tenant row to insert (when {@code insert}) or whose profile to update, and its scope catalogue
     * to write when {@linkplain Stated#stated() stated}.
     */
    record TenantChange(UUID tenant, SecurityProfile profile, boolean insert, Stated<ScopeCatalogue> scopes) {

        /** A change of the profile alone. */
        TenantChange(UUID tenant, SecurityProfile profile, boolean insert) {
            this(tenant, profile, insert, Stated.absent());
        }
    }

    /** The columns to write on one client: only those {@linkplain Stated#stated() stated}. */
    record ClientChange(
            ClientEntry client, Stated<SenderConstraint> senderConstraint, Stated<List<String>> userAudiences,
            Stated<String> resourceIdentifier, Stated<Instant> grantsValidAfter) {

        boolean isEmpty() {
            return !senderConstraint.stated() && !userAudiences.stated()
                    && !resourceIdentifier.stated() && !grantsValidAfter.stated();
        }
    }

    /**
     * A client to create, with every value checked. Lists are empty when none was declared, and
     * {@code jwks}, {@code assertionIssuer} and {@code assertionSubject} are {@code null} unless the
     * authentication method needs them.
     */
    record ClientCreation(
            ClientEntry client, ClientAuthMethod authMethod, SenderConstraint senderConstraint,
            List<String> grants, List<String> scopes, List<String> audiences,
            String assertionIssuer, String assertionSubject, String jwks,
            List<String> userAudiences, String resourceIdentifier, Instant grantsValidAfter) {
    }

    /** A line to log: at warning level when {@code warning}. Never carries a secret. */
    record Event(boolean warning, String message) {
    }

    /**
     * @param revision the revision to store, or empty when nothing is applied
     * @param digest   the digest of the content applied under it
     * @param tenants  the registry changes
     * @param clients  the client changes
     * @param creations the clients to create
     * @param events   what to log
     */
    record Plan(OptionalLong revision, String digest, List<TenantChange> tenants, List<ClientChange> clients,
            List<ClientCreation> creations, List<Event> events) {

        boolean appliesNothing() {
            return revision.isEmpty();
        }
    }

    /**
     * Plans a declaration.
     *
     * @throws IllegalStateException if a declared value would be refused
     */
    static Plan plan(SecurityDeclaration declaration, Policy policy, Store store) {
        Applied stored = store.applied();
        if (stored.revision() > declaration.revision()) {
            return new Plan(OptionalLong.empty(), null, List.of(), List.of(), List.of(), List.of(new Event(true,
                    "security declaration: revision " + declaration.revision() + " is lower than the revision "
                            + stored.revision() + " already applied; nothing written")));
        }
        String digest = declaration.digest();
        if (stored.revision() == declaration.revision() && stored.digest() != null
                && !stored.digest().equals(digest)) {
            throw refused("revision " + declaration.revision() + " was applied with different content; "
                    + "raise the revision to declare something else");
        }
        List<Event> events = new ArrayList<>();
        Map<UUID, SecurityProfile> after = new HashMap<>();
        Map<UUID, ScopeCatalogue> catalogues = new HashMap<>();
        List<TenantChange> tenants = declaration.tenants().stream()
                .map(entry -> tenantChange(entry, policy, store, events, after, catalogues))
                .flatMap(Optional::stream)
                .toList();
        List<ClientChange> clients = new ArrayList<>();
        List<ClientCreation> creations = new ArrayList<>();
        for (ClientEntry entry : declaration.clients()) {
            checkResources(entry, policy);
            checkRegistration(entry, policy);
            Optional<StoredClient> found = store.client(entry.tenant(), entry.baseline(), entry.clientId());
            if (found.isPresent()) {
                clientChange(entry, found.get(), policy, store, events, after).ifPresent(clients::add);
            } else if (entry.registration().isEmpty()) {
                events.add(new Event(true, "security declaration: no " + entry.describe()
                        + " and no registration to create it; nothing set"));
            } else {
                creations.add(creation(entry, policy, store, events, after, catalogues));
            }
        }
        return new Plan(OptionalLong.of(declaration.revision()), digest, tenants, List.copyOf(clients),
                List.copyOf(creations), List.copyOf(events));
    }

    private static Optional<TenantChange> tenantChange(TenantEntry entry, Policy policy, Store store,
            List<Event> events, Map<UUID, SecurityProfile> after, Map<UUID, ScopeCatalogue> catalogues) {
        SecurityProfile declared = entry.profile();
        if (!declared.isAvailable()) {
            throw refused("tenant " + entry.tenant() + ": profile " + declared.wireName()
                    + " is not available yet: only standard can be served");
        }
        if (declared.isBelow(policy.minimum())) {
            throw refused("tenant " + entry.tenant() + ": profile " + declared.wireName()
                    + " is below iam.security.minimum-profile=" + policy.minimum().wireName());
        }
        after.put(entry.tenant(), declared);
        Stated<ScopeCatalogue> scopes = catalogueChange(entry, policy, store, events, catalogues);
        Optional<SecurityProfile> stored = store.profile(entry.tenant());
        if (stored.isEmpty()) {
            events.add(new Event(false, "security declaration: tenant " + entry.tenant()
                    + " registered at the " + declared.wireName() + " profile"));
            return Optional.of(new TenantChange(entry.tenant(), declared, true, scopes));
        }
        if (stored.get() == declared && !scopes.stated()) {
            return Optional.empty();
        }
        if (stored.get() != declared) {
            events.add(new Event(declared.isBelow(stored.get()), "security declaration: tenant " + entry.tenant()
                    + " profile " + (declared.isBelow(stored.get()) ? "lowered " : "raised ")
                    + stored.get().wireName() + " -> " + declared.wireName()));
        }
        return Optional.of(new TenantChange(entry.tenant(), declared, false, scopes));
    }

    /**
     * The tenant's catalogue to write, when the entry states one that differs from the stored one as a
     * set. A declared catalogue must be valid (RFC 6749 §3.3 scope tokens, {@code openid} among them,
     * OpenID Connect Discovery 1.0 §3) and must hold every scope a client of the realm holds.
     */
    private static Stated<ScopeCatalogue> catalogueChange(TenantEntry entry, Policy policy, Store store,
            List<Event> events, Map<UUID, ScopeCatalogue> catalogues) {
        if (!entry.scopes().stated()) {
            return Stated.absent();
        }
        String who = "tenant " + entry.tenant();
        ScopeCatalogue declared;
        if (entry.scopes().value() == null) {
            declared = ScopeCatalogue.NOT_DECLARED;
        } else {
            try {
                declared = ScopeCatalogue.declared(entry.scopes().value());
            } catch (IllegalArgumentException e) {
                throw refused(who + ": scopes is refused: " + e.getMessage());
            }
        }
        catalogues.put(entry.tenant(), declared);
        ScopeCatalogue stored = store.catalogue(entry.tenant());
        if (sameCatalogue(declared, stored)) {
            return Stated.absent();
        }
        if (declared.isDeclared()) {
            for (String scope : declared.published()) {
                if (!policy.offered().permits(scope)) {
                    throw refused(who + ": scopes holds " + scope + ", which the installation does not offer "
                            + "(iam.oidc.scopes-offered); a realm's catalogue only narrows it");
                }
            }
        }
        for (HeldScope held : store.heldScopes(entry.tenant())) {
            if (!declared.permits(held.scope())) {
                throw refused(who + ": scopes leaves out " + held.scope() + ", which client " + held.clientId()
                        + " (baseline " + held.baseline() + ") holds; a catalogue never orphans a client's scope");
            }
        }
        events.add(new Event(!declared.isDeclared(), "security declaration: " + who + " scope catalogue "
                + (declared.isDeclared()
                        ? "set to " + String.join(" ", declared.published())
                        : "cleared: it publishes the server-wide default, and only client registration bounds "
                                + "its requests")));
        return Stated.of(declared);
    }

    /** Both undeclared, or both declared with the same values in any order. */
    private static boolean sameCatalogue(ScopeCatalogue a, ScopeCatalogue b) {
        if (a.isDeclared() != b.isDeclared()) {
            return false;
        }
        return !a.isDeclared() || Set.copyOf(a.published()).equals(Set.copyOf(b.published()));
    }

    private static Optional<ClientChange> clientChange(ClientEntry entry, StoredClient stored, Policy policy,
            Store store, List<Event> events, Map<UUID, SecurityProfile> after) {
        requireSameRegistration(entry, stored);
        SecurityProfile profile = after.getOrDefault(entry.tenant(),
                store.profile(entry.tenant()).orElse(SecurityProfile.STANDARD));
        if (entry.senderConstraint().stated()) {
            checkMode(entry.describe(), entry.senderConstraint().value(), stored.publicClient(), stored.authMethod(),
                    profile, policy);
        }
        ClientChange change = new ClientChange(entry,
                changed(entry.senderConstraint(), stored.senderConstraint()),
                changed(entry.userAudiences(), stored.userAudiences()),
                changed(entry.resourceIdentifier(), stored.resourceIdentifier()),
                changed(entry.grantsValidAfter(), stored.grantsValidAfter()));
        events(entry, stored, change, events);
        return change.isEmpty() ? Optional.empty() : Optional.of(change);
    }

    private static <T> Stated<T> changed(Stated<T> declared, T stored) {
        return declared.stated() && !Objects.equals(declared.value(), stored) ? declared : Stated.absent();
    }

    /**
     * Plans the creation of a client that does not exist: every registration value it needs, checked
     * with the refusals of an update.
     */
    private static ClientCreation creation(ClientEntry entry, Policy policy, Store store, List<Event> events,
            Map<UUID, SecurityProfile> after, Map<UUID, ScopeCatalogue> catalogues) {
        String who = entry.describe();
        Registration declared = entry.registration();
        SecurityProfile profile = Optional.ofNullable(after.get(entry.tenant()))
                .or(() -> store.profile(entry.tenant()))
                .orElseThrow(() -> refused(who + ": the tenant is not registered, and a client is created only in a "
                        + "registered tenant (iam.tenancy.registered-tenants, or the declaration's tenants)"));
        ClientAuthMethod method = declared.authMethod().value();
        if (method == null) {
            throw refused(who + " does not exist and names no auth_method, so it cannot be created");
        }
        SenderConstraint mode = entry.senderConstraint().value();
        if (mode == null) {
            throw refused(who + " does not exist and names no sender_constraint: a created client's mode is "
                    + "declared, never defaulted");
        }
        List<String> grants = valueOr(declared.grants(), List.of());
        if (grants.isEmpty()) {
            throw refused(who + " does not exist and names no grants, so it cannot be created");
        }
        String issuer = declared.assertionIssuer().value();
        String subject = declared.assertionSubject().value();
        String jwks = declared.jwks().value();
        if (method == ClientAuthMethod.WORKLOAD_IDENTITY) {
            if (issuer == null || subject == null) {
                throw refused(who + ": a workload_identity client is created with its assertion_issuer and "
                        + "assertion_subject");
            }
            if (jwks != null) {
                throw refused(who + ": a workload_identity client holds no jwks");
            }
        } else {
            if (jwks == null) {
                throw refused(who + ": a private_key_jwt client is created with its jwks");
            }
            if (issuer != null || subject != null) {
                throw refused(who + ": only a workload_identity client has an assertion_issuer or assertion_subject");
            }
        }
        checkMode(who, mode, false, method, profile, policy);
        ScopeCatalogue catalogue = policy.offered().narrowedBy(catalogues.containsKey(entry.tenant())
                ? catalogues.get(entry.tenant()) : store.catalogue(entry.tenant()));
        for (String scope : valueOr(declared.scopes(), List.<String>of())) {
            if (!catalogue.permits(scope)) {
                throw refused(who + ": scopes holds " + scope + ", which is not offered in its realm (the "
                        + "installation's scope set narrowed by the realm's scope catalogue)");
            }
        }
        if (mode == SenderConstraint.NONE) {
            events.add(new Event(true, "security declaration: " + who + " is declared none: its tokens are unbound"));
        }
        events.add(new Event(false, "security declaration: " + who + " created, authenticating by "
                + method.name().toLowerCase(Locale.ROOT) + ", grants " + String.join(",", grants)
                + ", sender constraint " + mode.wireName()));
        return new ClientCreation(entry, method, mode, grants, valueOr(declared.scopes(), List.of()),
                valueOr(declared.audiences(), List.of()), issuer, subject, jwks,
                valueOr(entry.userAudiences(), List.of()), entry.resourceIdentifier().value(),
                entry.grantsValidAfter().value());
    }

    private static <T> T valueOr(Stated<T> stated, T otherwise) {
        return stated.stated() && stated.value() != null ? stated.value() : otherwise;
    }

    /**
     * The refusals of a declared registration that need nothing stored, so a refused value fails
     * startup whether or not the client exists yet.
     */
    private static void checkRegistration(ClientEntry entry, Policy policy) {
        String who = entry.describe();
        Registration declared = entry.registration();
        if (declared.authMethod().stated()) {
            ClientAuthMethod method = declared.authMethod().value();
            if (method == null) {
                throw refused(who + ": auth_method cannot be cleared");
            }
            if (method.holdsSecret()) {
                throw refused(who + ": auth_method " + method.name().toLowerCase(Locale.ROOT)
                        + " authenticates by a secret, and a secret is never declared");
            }
            if (method != ClientAuthMethod.PRIVATE_KEY_JWT && method != ClientAuthMethod.WORKLOAD_IDENTITY) {
                throw refused(who + ": a declared client authenticates by private_key_jwt or workload_identity");
            }
        }
        if (declared.grants().stated()) {
            declared.grants().value().forEach(grant -> {
                if (!DECLARABLE_GRANTS.contains(grant)) {
                    throw refused(who + ": grants may hold only " + String.join(", ", DECLARABLE_GRANTS)
                            + ", which a declaration configures completely");
                }
            });
        }
        if (declared.scopes().stated()) {
            declared.scopes().value().forEach(scope -> {
                if (!ScopeCatalogue.isScopeToken(scope)) {
                    throw refused(who + ": scopes holds a value that is not a scope token (RFC 6749 §3.3)");
                }
            });
        }
        if (declared.audiences().stated()) {
            declared.audiences().value().forEach(audience -> checkResource(who, "audiences", audience, policy));
        }
        checkAssertionValue(who, "assertion_issuer", declared.assertionIssuer());
        checkAssertionValue(who, "assertion_subject", declared.assertionSubject());
        if (declared.jwks().stated() && declared.jwks().value() != null) {
            checkJwks(who, declared.jwks().value());
        }
    }

    /** Compared byte for byte with a token's {@code iss} or {@code sub}, so stored exactly as it will be presented (V12). */
    private static void checkAssertionValue(String who, String column, Stated<String> value) {
        if (!value.stated() || value.value() == null) {
            return;
        }
        String v = value.value();
        if (v.isEmpty() || !v.strip().equals(v) || v.length() > MAX_ASSERTION_LENGTH) {
            throw refused(who + ": " + column + " must be non-empty, without surrounding white space, and at most "
                    + MAX_ASSERTION_LENGTH + " characters");
        }
    }

    /** Public keys only, 1 to 10 of them, at most 16 KiB: what V9's constraint stores. */
    private static void checkJwks(String who, String jwks) {
        JsonNode set;
        try {
            set = new ObjectMapper().readTree(jwks);
        } catch (IOException e) {
            throw refused(who + ": jwks is not valid JSON");
        }
        JsonNode keys = set.get("keys");
        if (jwks.getBytes(StandardCharsets.UTF_8).length > MAX_JWKS_BYTES || keys == null || !keys.isArray()
                || keys.isEmpty() || keys.size() > MAX_JWKS_KEYS) {
            throw refused(who + ": jwks must be a JWK Set of 1 to " + MAX_JWKS_KEYS + " keys, at most "
                    + MAX_JWKS_BYTES + " bytes");
        }
        keys.forEach(key -> {
            if (!key.isObject()) {
                throw refused(who + ": jwks holds a key that is not a JSON object");
            }
            PRIVATE_KEY_MEMBERS.forEach(member -> {
                if (key.has(member)) {
                    throw refused(who + ": jwks holds private or symmetric key material; declare public keys only");
                }
            });
        });
    }

    /**
     * A registration value stated for a client that exists must be the stored one: the declaration
     * updates such a client within its columns and never replaces it.
     */
    private static void requireSameRegistration(ClientEntry entry, StoredClient stored) {
        Registration declared = entry.registration();
        Registered registered = stored.registered();
        List<String> differing = new ArrayList<>();
        if (declared.authMethod().stated() && declared.authMethod().value() != stored.authMethod()) {
            differing.add("auth_method");
        }
        sameSet(declared.grants(), registered.grants(), "grants", differing);
        sameSet(declared.scopes(), registered.scopes(), "scopes", differing);
        sameSet(declared.audiences(), registered.audiences(), "audiences", differing);
        if (declared.assertionIssuer().stated()
                && !Objects.equals(declared.assertionIssuer().value(), registered.assertionIssuer())) {
            differing.add("assertion_issuer");
        }
        if (declared.assertionSubject().stated()
                && !Objects.equals(declared.assertionSubject().value(), registered.assertionSubject())) {
            differing.add("assertion_subject");
        }
        if (declared.jwks().stated() && !sameJson(declared.jwks().value(), registered.jwks())) {
            differing.add("jwks");
        }
        if (!differing.isEmpty()) {
            throw refused(entry.describe() + " exists, and its " + String.join(", ", differing)
                    + " differ from the declaration: a client that exists is updated only in sender_constraint, "
                    + "user_audiences, resource_identifier and grants_valid_after, and never replaced");
        }
    }

    private static void sameSet(Stated<List<String>> declared, List<String> stored, String column,
            List<String> differing) {
        if (declared.stated() && !Set.copyOf(declared.value()).equals(Set.copyOf(stored))) {
            differing.add(column);
        }
    }

    /** Two JSON texts with the same content, whatever the order of members ({@code jsonb} reorders them). */
    private static boolean sameJson(String declared, String stored) {
        if (declared == null || stored == null) {
            return declared == null && stored == null;
        }
        try {
            ObjectMapper json = new ObjectMapper();
            return json.readTree(declared).equals(json.readTree(stored));
        } catch (IOException e) {
            return false;
        }
    }

    /** The checks that need nothing stored, so a typo fails startup even for a client not created yet. */
    private static void checkResources(ClientEntry entry, Policy policy) {
        String who = entry.describe();
        if (entry.userAudiences().stated()) {
            entry.userAudiences().value().forEach(resource -> checkResource(who, "user_audiences", resource, policy));
        }
        if (entry.resourceIdentifier().stated() && entry.resourceIdentifier().value() != null) {
            checkResource(who, "resource_identifier", entry.resourceIdentifier().value(), policy);
        }
    }

    private static void checkMode(String who, SenderConstraint mode, boolean publicClient, ClientAuthMethod authMethod,
            SecurityProfile profile, Policy policy) {
        if (publicClient && mode != SenderConstraint.DPOP) {
            throw refused(who + ": a public client is always dpop, not " + mode.wireName());
        }
        if (!publicClient && !mode.permits(authMethod)) {
            throw refused(who + ": a client authenticating by " + authMethod
                    + " may not hold the sender constraint " + mode.wireName());
        }
        if (mode == SenderConstraint.MTLS && !policy.certificatesBelieved()) {
            throw refused(who + ": mtls needs a client certificate this deployment believes");
        }
        if (mode == SenderConstraint.NONE && !policy.allowUnboundClients()) {
            throw refused(who + ": none requires iam.security.allow-unbound-clients=true");
        }
        if (mode == SenderConstraint.NONE && profile == SecurityProfile.FAPI2) {
            throw refused(who + ": none is refused for a tenant on fapi2");
        }
    }

    private static void checkResource(String who, String column, String value, Policy policy) {
        if (!ResourceIndicators.isResourceIdentifier(value)) {
            throw refused(who + ": " + column + " holds a value that is not an absolute URI without a fragment");
        }
        if (!policy.issuer().isBlank() && stripSlash(value).equals(stripSlash(policy.issuer()))) {
            throw refused(who + ": " + column + " holds the issuer, which is never an audience");
        }
    }

    private static String stripSlash(String value) {
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }

    private static void events(ClientEntry entry, StoredClient stored, ClientChange change, List<Event> events) {
        String who = entry.describe();
        if (entry.senderConstraint().stated() && entry.senderConstraint().value() == SenderConstraint.NONE) {
            events.add(new Event(true, "security declaration: " + who + " is declared none: its tokens are unbound"));
        }
        if (change.senderConstraint().stated()) {
            SenderConstraint to = change.senderConstraint().value();
            boolean raisesFromNone = stored.senderConstraint() == SenderConstraint.NONE;
            events.add(new Event(true, "security declaration: " + who + " sender_constraint "
                    + stored.senderConstraint().wireName() + " -> " + to.wireName()
                    + (raisesFromNone ? "; its unbound refresh families end" : "; new grants only")));
        }
        if (change.userAudiences().stated()) {
            Set<String> removed = new java.util.LinkedHashSet<>(stored.userAudiences());
            removed.removeAll(Set.copyOf(change.userAudiences().value()));
            events.add(new Event(!removed.isEmpty(), "security declaration: " + who + " user_audiences changed"
                    + (removed.isEmpty() ? "" : ", " + removed.size() + " removed")));
        }
        if (change.resourceIdentifier().stated()) {
            events.add(new Event(false, "security declaration: " + who + " resource_identifier changed"));
        }
        if (change.grantsValidAfter().stated()) {
            Instant to = change.grantsValidAfter().value();
            boolean revives = to == null || (stored.grantsValidAfter() != null && to.isBefore(stored.grantsValidAfter()));
            events.add(new Event(true, "security declaration: " + who + " grants_valid_after moved to " + to
                    + (revives ? "; families created before " + stored.grantsValidAfter()
                            + " that it refused become usable again" : "")));
        }
    }

    private static IllegalStateException refused(String message) {
        return new IllegalStateException("security declaration: " + message);
    }
}
