package dev.tessera.iam.adapter.persistence.tenancy;

import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.ClientEntry;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.Stated;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.TenantEntry;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ResourceIndicators;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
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
 * <p>A lower revision than the stored one plans nothing. A declared client that does not exist is a
 * warning and writes nothing: this writer updates a client, it never creates one. A column is
 * written only when its stated value differs from the stored one.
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
     */
    record Policy(SecurityProfile minimum, boolean allowUnboundClients, boolean certificatesBelieved, String issuer) {
    }

    /** What is stored: the registry, the clients and the revision last applied. */
    interface Store {

        /** The revision applied last and a digest of its content ({@code null} while none is applied). */
        Applied applied();

        Optional<SecurityProfile> profile(UUID tenant);

        Optional<StoredClient> client(UUID tenant, UUID baseline, String clientId);
    }

    /** @param revision the highest revision applied (0 before any); @param digest its content digest, or {@code null} */
    record Applied(long revision, String digest) {
    }

    /** The columns of a stored client the declaration reads. */
    record StoredClient(
            boolean publicClient, ClientAuthMethod authMethod, SenderConstraint senderConstraint,
            List<String> userAudiences, String resourceIdentifier, Instant grantsValidAfter) {
    }

    /** A tenant row to insert (when {@code insert}) or whose profile to update. */
    record TenantChange(UUID tenant, SecurityProfile profile, boolean insert) {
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

    /** A line to log: at warning level when {@code warning}. Never carries a secret. */
    record Event(boolean warning, String message) {
    }

    /**
     * @param revision the revision to store, or empty when nothing is applied
     * @param digest   the digest of the content applied under it
     * @param tenants  the registry changes
     * @param clients  the client changes
     * @param events   what to log
     */
    record Plan(OptionalLong revision, String digest, List<TenantChange> tenants, List<ClientChange> clients, List<Event> events) {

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
            return new Plan(OptionalLong.empty(), null, List.of(), List.of(), List.of(new Event(true,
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
        List<TenantChange> tenants = declaration.tenants().stream()
                .map(entry -> tenantChange(entry, policy, store, events, after))
                .flatMap(Optional::stream)
                .toList();
        List<ClientChange> clients = declaration.clients().stream()
                .map(entry -> clientChange(entry, policy, store, events, after))
                .flatMap(Optional::stream)
                .toList();
        return new Plan(OptionalLong.of(declaration.revision()), digest, tenants, clients, List.copyOf(events));
    }

    private static Optional<TenantChange> tenantChange(
            TenantEntry entry, Policy policy, Store store, List<Event> events, Map<UUID, SecurityProfile> after) {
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
        Optional<SecurityProfile> stored = store.profile(entry.tenant());
        if (stored.isEmpty()) {
            events.add(new Event(false, "security declaration: tenant " + entry.tenant()
                    + " registered at the " + declared.wireName() + " profile"));
            return Optional.of(new TenantChange(entry.tenant(), declared, true));
        }
        if (stored.get() == declared) {
            return Optional.empty();
        }
        events.add(new Event(declared.isBelow(stored.get()), "security declaration: tenant " + entry.tenant()
                + " profile " + (declared.isBelow(stored.get()) ? "lowered " : "raised ")
                + stored.get().wireName() + " -> " + declared.wireName()));
        return Optional.of(new TenantChange(entry.tenant(), declared, false));
    }

    private static Optional<ClientChange> clientChange(
            ClientEntry entry, Policy policy, Store store, List<Event> events, Map<UUID, SecurityProfile> after) {
        checkResources(entry, policy);
        Optional<StoredClient> found = store.client(entry.tenant(), entry.baseline(), entry.clientId());
        if (found.isEmpty()) {
            events.add(new Event(true, "security declaration: no " + entry.describe() + "; nothing set"));
            return Optional.empty();
        }
        StoredClient stored = found.get();
        SecurityProfile profile = after.getOrDefault(entry.tenant(),
                store.profile(entry.tenant()).orElse(SecurityProfile.STANDARD));
        if (entry.senderConstraint().stated()) {
            checkMode(entry.describe(), entry.senderConstraint().value(), stored, profile, policy);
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

    private static void checkMode(
            String who, SenderConstraint mode, StoredClient stored, SecurityProfile profile, Policy policy) {
        if (stored.publicClient() && mode != SenderConstraint.DPOP) {
            throw refused(who + ": a public client is always dpop, not " + mode.wireName());
        }
        if (!stored.publicClient() && !mode.permits(stored.authMethod())) {
            throw refused(who + ": a client authenticating by " + stored.authMethod()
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
