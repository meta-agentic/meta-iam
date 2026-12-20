package dev.tessera.iam.adapter.persistence.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.ClientEntry;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.Registration;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.Stated;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.TenantEntry;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Applied;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Event;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.HeldScope;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Plan;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Policy;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Registered;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Store;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.StoredClient;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

@DisplayName("SecurityDeclarationPlanner — what a declaration writes, and what fails startup")
class SecurityDeclarationPlannerTest {

    private static final UUID TENANT = UUID.fromString("7e5a0000-0000-4000-a000-00000000000a");
    private static final UUID BASELINE = new UUID(0L, 0L);
    private static final String ISSUER = "https://issuer.example";
    private static final Instant T = Instant.parse("2026-12-09T08:00:00Z");
    /** A stored client registered for nothing the declaration compares. */
    private static final Registered NOTHING = new Registered(List.of(), List.of(), List.of(), null, null, null);

    private static final Applied NONE_APPLIED = new Applied(0, null);
    private static final Policy DEFAULT = new Policy(SecurityProfile.STANDARD, false, false, ISSUER);
    private static final Policy UNBOUND_ALLOWED = new Policy(SecurityProfile.STANDARD, true, false, ISSUER);
    private static final Policy CERTIFICATES = new Policy(SecurityProfile.STANDARD, false, true, ISSUER);

    private static final StoredClient CONFIDENTIAL = new StoredClient(
            false, ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.DPOP, List.of("https://a", "https://b"),
            "https://me", T, NOTHING);

    /**
     * A store with one tenant, one client and an optional applied revision, and the tenant's stored
     * scope catalogue and the scopes its clients hold.
     */
    private record Fake(Applied applied, Optional<SecurityProfile> tenant, Optional<StoredClient> client,
            ScopeCatalogue catalogue, List<HeldScope> held) implements Store {

        Fake(Applied applied, Optional<SecurityProfile> tenant, Optional<StoredClient> client) {
            this(applied, tenant, client, ScopeCatalogue.NOT_DECLARED, List.of());
        }

        @Override
        public Optional<SecurityProfile> profile(UUID id) {
            return tenant;
        }

        @Override
        public ScopeCatalogue catalogue(UUID id) {
            return catalogue;
        }

        @Override
        public List<HeldScope> heldScopes(UUID id) {
            return held;
        }

        @Override
        public Optional<StoredClient> client(UUID id, UUID baseline, String clientId) {
            return client;
        }
    }

    private static Fake storing(StoredClient client) {
        return new Fake(NONE_APPLIED, Optional.of(SecurityProfile.STANDARD), Optional.of(client));
    }

    private static final Stated<SenderConstraint> NO_MODE = Stated.absent();

    private static ClientEntry modeOnly(SenderConstraint mode) {
        return entry(Stated.of(mode), Stated.absent(), Stated.absent(), Stated.absent());
    }

    private static ClientEntry entry(
            Stated<SenderConstraint> mode, Stated<List<String>> audiences, Stated<String> resource,
            Stated<Instant> after) {
        return new ClientEntry(TENANT, BASELINE, "web", mode, audiences, resource, after);
    }

    private static SecurityDeclaration declaring(ClientEntry... clients) {
        return new SecurityDeclaration(5, List.of(), List.of(clients));
    }

    private static Plan plan(SecurityDeclaration declaration, Policy policy, Store store) {
        return SecurityDeclarationPlanner.plan(declaration, policy, store);
    }

    private static boolean warns(Plan plan, String fragment) {
        return plan.events().stream().anyMatch(e -> e.warning() && e.message().contains(fragment));
    }

    // ---------------------------------------------------------------- revision

    @Test
    @DisplayName("a revision lower than the applied one writes nothing and warns")
    void lowerRevisionWritesNothing() {
        Store applied = new Fake(new Applied(6, null), Optional.of(SecurityProfile.STANDARD), Optional.of(CONFIDENTIAL));
        Plan plan = plan(declaring(modeOnly(SenderConstraint.MTLS)), CERTIFICATES, applied);
        assertThat(plan.appliesNothing()).isTrue();
        assertThat(plan.clients()).isEmpty();
        assertThat(plan.tenants()).isEmpty();
        assertThat(plan.events()).extracting(Event::warning).containsExactly(true);
    }

    @Test
    @DisplayName("the same revision is applied again, so a client created later gets its values")
    void sameRevisionIsApplied() {
        Store applied = new Fake(new Applied(5, null), Optional.of(SecurityProfile.STANDARD), Optional.of(CONFIDENTIAL));
        assertThat(plan(declaring(modeOnly(SenderConstraint.MTLS)), CERTIFICATES, applied).revision())
                .hasValue(5);
    }

    @Test
    @DisplayName("the same revision with the same content is applied again")
    void sameRevisionSameContentIsApplied() {
        SecurityDeclaration declaration = declaring(modeOnly(SenderConstraint.MTLS));
        Store applied = new Fake(new Applied(5, declaration.digest()), Optional.of(SecurityProfile.STANDARD),
                Optional.of(CONFIDENTIAL));
        assertThat(plan(declaration, CERTIFICATES, applied).revision()).hasValue(5);
    }

    @Test
    @DisplayName("the same revision with different content fails startup")
    void sameRevisionOtherContentFails() {
        Store applied = new Fake(new Applied(5, "digest-of-something-else"), Optional.of(SecurityProfile.STANDARD),
                Optional.of(CONFIDENTIAL));
        assertThatThrownBy(() -> plan(declaring(modeOnly(SenderConstraint.MTLS)), CERTIFICATES, applied))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("different content");
    }

    @Test
    @DisplayName("the digest does not depend on how the file was formatted")
    void digestIgnoresFormatting() {
        String compact = "{\"revision\":1,\"tenants\":[{\"tenant\":\"" + TENANT + "\",\"profile\":\"standard\"}]}";
        String spaced = "{ \"revision\": 1,\n \"tenants\": [ { \"profile\": \"standard\", \"tenant\": \"" + TENANT + "\" } ] }";
        assertThat(SecurityDeclaration.parse(compact, Optional.empty()).digest())
                .isEqualTo(SecurityDeclaration.parse(spaced, Optional.empty()).digest());
    }

    @Test
    @DisplayName("a higher revision is applied and becomes the stored one")
    void higherRevisionIsApplied() {
        Store applied = new Fake(new Applied(4, null), Optional.of(SecurityProfile.STANDARD), Optional.of(CONFIDENTIAL));
        assertThat(plan(declaring(), DEFAULT, applied).revision()).hasValue(5);
    }

    // ---------------------------------------------------------------- tenant profile

    private static SecurityDeclaration tenant(SecurityProfile profile) {
        return new SecurityDeclaration(5, List.of(new TenantEntry(TENANT, profile)), List.of());
    }

    @Test
    @DisplayName("a declared tenant that is not registered is inserted at its declared profile")
    void unregisteredTenantIsInserted() {
        Plan plan = plan(tenant(SecurityProfile.STANDARD), DEFAULT,
                new Fake(NONE_APPLIED, Optional.empty(), Optional.empty()));
        assertThat(plan.tenants()).singleElement().satisfies(change -> assertThat(change.insert()).isTrue());
    }

    @Test
    @DisplayName("a declared profile equal to the stored one writes nothing")
    void sameProfileWritesNothing() {
        assertThat(plan(tenant(SecurityProfile.STANDARD), DEFAULT, storing(CONFIDENTIAL)).tenants()).isEmpty();
    }

    @Test
    @DisplayName("fapi2 fails startup until it is built")
    void fapi2IsNotAvailable() {
        assertThatThrownBy(() -> plan(tenant(SecurityProfile.FAPI2), DEFAULT, storing(CONFIDENTIAL)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("fapi2")
                .hasMessageContaining("not available");
    }

    @Test
    @DisplayName("a profile below iam.security.minimum-profile fails startup")
    void belowMinimumFails() {
        Policy requiresFapi2 = new Policy(SecurityProfile.FAPI2, false, false, ISSUER);
        assertThatThrownBy(() -> plan(tenant(SecurityProfile.STANDARD), requiresFapi2, storing(CONFIDENTIAL)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("minimum-profile");
    }

    @Test
    @DisplayName("lowering a stored profile writes its event at warning level")
    void loweringWarns() {
        Store onFapi2 = new Fake(NONE_APPLIED, Optional.of(SecurityProfile.FAPI2), Optional.empty());
        Plan plan = plan(tenant(SecurityProfile.STANDARD), DEFAULT, onFapi2);
        assertThat(plan.tenants()).hasSize(1);
        assertThat(warns(plan, "lowered fapi2 -> standard")).isTrue();
    }

    // ---------------------------------------------------------------- client: a missing client

    @Test
    @DisplayName("a declared client that does not exist writes nothing and warns")
    void missingClientWritesNothing() {
        Plan plan = plan(declaring(modeOnly(SenderConstraint.DPOP)), DEFAULT,
                new Fake(NONE_APPLIED, Optional.of(SecurityProfile.STANDARD), Optional.empty()));
        assertThat(plan.clients()).isEmpty();
        assertThat(warns(plan, "nothing set")).isTrue();
    }

    @Test
    @DisplayName("a bad audience fails startup even for a client that does not exist yet")
    void badAudienceFailsForAMissingClient() {
        Store none = new Fake(NONE_APPLIED, Optional.of(SecurityProfile.STANDARD), Optional.empty());
        assertThatThrownBy(() -> plan(declaring(audiences("relative")), DEFAULT, none))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("user_audiences");
    }

    // ---------------------------------------------------------------- client: sender constraint

    /** Mode, stored client, policy and the fragment of the refusal. */
    static Stream<Arguments> refusedModes() {
        StoredClient publicClient = new StoredClient(
                true, null, SenderConstraint.DPOP, List.of(), null, null, NOTHING);
        StoredClient mtlsClient = new StoredClient(
                false, ClientAuthMethod.MTLS, SenderConstraint.MTLS, List.of(), null, null, NOTHING);
        StoredClient workload = new StoredClient(
                false, ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.DPOP, List.of(), null, null, NOTHING);
        return Stream.of(
                Arguments.of("mtls for a public client", SenderConstraint.MTLS, publicClient, CERTIFICATES, "public"),
                Arguments.of("none for a public client", SenderConstraint.NONE, publicClient, UNBOUND_ALLOWED, "public"),
                Arguments.of("dpop for an mTLS-authenticated client", SenderConstraint.DPOP, mtlsClient, DEFAULT,
                        "may not hold"),
                Arguments.of("none for an mTLS-authenticated client", SenderConstraint.NONE, mtlsClient,
                        UNBOUND_ALLOWED, "may not hold"),
                Arguments.of("none for a workload-identity client", SenderConstraint.NONE, workload, UNBOUND_ALLOWED,
                        "may not hold"),
                Arguments.of("mtls where no certificate is believed", SenderConstraint.MTLS, CONFIDENTIAL, DEFAULT,
                        "believes"),
                Arguments.of("none where unbound clients are not allowed", SenderConstraint.NONE, CONFIDENTIAL, DEFAULT,
                        "allow-unbound-clients"));
    }

    @ParameterizedTest(name = "{0} fails startup")
    @MethodSource("refusedModes")
    void refusedModeFailsStartup(String name, SenderConstraint mode, StoredClient stored, Policy policy,
            String fragment) {
        assertThatThrownBy(() -> plan(declaring(modeOnly(mode)), policy, storing(stored)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(fragment);
    }

    /** Mode, stored client and policy that accept it. */
    static Stream<Arguments> acceptedModes() {
        StoredClient mtlsClient = new StoredClient(
                false, ClientAuthMethod.MTLS, SenderConstraint.DPOP, List.of(), null, null, NOTHING);
        return Stream.of(
                Arguments.of("mtls where the certificate is believed", SenderConstraint.MTLS, CONFIDENTIAL, CERTIFICATES),
                Arguments.of("none where unbound clients are allowed", SenderConstraint.NONE, CONFIDENTIAL,
                        UNBOUND_ALLOWED),
                Arguments.of("mtls for an mTLS-authenticated client", SenderConstraint.MTLS, mtlsClient, CERTIFICATES));
    }

    @ParameterizedTest(name = "{0} is written")
    @MethodSource("acceptedModes")
    void acceptedModeIsWritten(String name, SenderConstraint mode, StoredClient stored, Policy policy) {
        Plan plan = plan(declaring(modeOnly(mode)), policy, storing(stored));
        assertThat(plan.clients()).singleElement()
                .satisfies(change -> assertThat(change.senderConstraint().value()).isEqualTo(mode));
    }

    @Test
    @DisplayName("none is refused for a tenant on fapi2")
    void noneUnderFapi2Fails() {
        Store onFapi2 = new Fake(NONE_APPLIED, Optional.of(SecurityProfile.FAPI2), Optional.of(CONFIDENTIAL));
        assertThatThrownBy(() -> plan(declaring(modeOnly(SenderConstraint.NONE)), UNBOUND_ALLOWED, onFapi2))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("fapi2");
    }

    @Test
    @DisplayName("declaring none writes its event at warning level")
    void declaringNoneWarns() {
        assertThat(warns(plan(declaring(modeOnly(SenderConstraint.NONE)), UNBOUND_ALLOWED, storing(CONFIDENTIAL)),
                "declared none")).isTrue();
    }

    @Test
    @DisplayName("a mode equal to the stored one writes nothing")
    void sameModeWritesNothing() {
        assertThat(plan(declaring(modeOnly(SenderConstraint.DPOP)), DEFAULT, storing(CONFIDENTIAL)).clients())
                .isEmpty();
    }

    @Test
    @DisplayName("raising a client from none says its unbound families end")
    void raisingFromNoneSaysSo() {
        StoredClient unbound = new StoredClient(
                false, ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.NONE, List.of(), null, null, NOTHING);
        assertThat(warns(plan(declaring(modeOnly(SenderConstraint.DPOP)), DEFAULT, storing(unbound)),
                "unbound refresh families end")).isTrue();
    }

    // ---------------------------------------------------------------- client: resources

    private static ClientEntry audiences(String... values) {
        return entry(NO_MODE, Stated.of(List.of(values)), Stated.absent(), Stated.absent());
    }

    private static ClientEntry resource(String value) {
        return entry(NO_MODE, Stated.absent(), Stated.of(value), Stated.absent());
    }

    static Stream<String> badResources() {
        return Stream.of("relative/path", "https://api.example#fragment", "has space:x", ISSUER, ISSUER + "/");
    }

    @ParameterizedTest(name = "user audience {0} fails startup")
    @MethodSource("badResources")
    void badAudienceFails(String value) {
        assertThatThrownBy(() -> plan(declaring(audiences(value)), DEFAULT, storing(CONFIDENTIAL)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("user_audiences");
    }

    @ParameterizedTest(name = "resource identifier {0} fails startup")
    @MethodSource("badResources")
    void badResourceIdentifierFails(String value) {
        assertThatThrownBy(() -> plan(declaring(resource(value)), DEFAULT, storing(CONFIDENTIAL)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("resource_identifier");
    }

    @Test
    @DisplayName("an audience equal to the issuer is not checked when the deployment names no issuer")
    void issuerComparisonNeedsAnIssuer() {
        Policy noIssuer = new Policy(SecurityProfile.STANDARD, false, false, "");
        assertThat(plan(declaring(audiences(ISSUER)), noIssuer, storing(CONFIDENTIAL)).clients()).hasSize(1);
    }

    @Test
    @DisplayName("a list equal to the stored one writes nothing")
    void sameAudiencesWriteNothing() {
        assertThat(plan(declaring(audiences("https://a", "https://b")), DEFAULT, storing(CONFIDENTIAL)).clients())
                .isEmpty();
    }

    @Test
    @DisplayName("removing an audience writes its event at warning level")
    void removingAnAudienceWarns() {
        assertThat(warns(plan(declaring(audiences("https://a")), DEFAULT, storing(CONFIDENTIAL)), "1 removed"))
                .isTrue();
    }

    @Test
    @DisplayName("adding an audience is not a warning")
    void addingAnAudienceDoesNotWarn() {
        Plan plan = plan(declaring(audiences("https://a", "https://b", "https://c")), DEFAULT, storing(CONFIDENTIAL));
        assertThat(plan.clients()).hasSize(1);
        assertThat(plan.events()).noneMatch(Event::warning);
    }

    @Test
    @DisplayName("a list is emptied by stating it empty")
    void emptyListEmpties() {
        assertThat(plan(declaring(audiences()), DEFAULT, storing(CONFIDENTIAL)).clients()).singleElement()
                .satisfies(change -> assertThat(change.userAudiences().value()).isEmpty());
    }

    @Test
    @DisplayName("an explicit null clears the resource identifier")
    void nullClearsResourceIdentifier() {
        assertThat(plan(declaring(resource(null)), DEFAULT, storing(CONFIDENTIAL)).clients()).singleElement()
                .satisfies(change -> assertThat(change.resourceIdentifier()).isEqualTo(Stated.of(null)));
    }

    // ---------------------------------------------------------------- client: grants_valid_after

    @Test
    @DisplayName("moving grants_valid_after writes its event at warning level")
    void movingGrantsValidAfterWarns() {
        ClientEntry moved = entry(NO_MODE, Stated.absent(), Stated.absent(), Stated.of(T.plusSeconds(60)));
        Plan plan = plan(declaring(moved), DEFAULT, storing(CONFIDENTIAL));
        assertThat(plan.clients()).hasSize(1);
        assertThat(warns(plan, "grants_valid_after")).isTrue();
    }

    @Test
    @DisplayName("moving grants_valid_after earlier says the families it refused become usable again")
    void movingEarlierRevivesFamilies() {
        ClientEntry earlier = entry(NO_MODE, Stated.absent(), Stated.absent(), Stated.of(T.minusSeconds(60)));
        assertThat(warns(plan(declaring(earlier), DEFAULT, storing(CONFIDENTIAL)), "become usable again")).isTrue();
    }

    @Test
    @DisplayName("clearing grants_valid_after says the families it refused become usable again")
    void clearingRevivesFamilies() {
        ClientEntry cleared = entry(NO_MODE, Stated.absent(), Stated.absent(), Stated.of(null));
        assertThat(warns(plan(declaring(cleared), DEFAULT, storing(CONFIDENTIAL)), "become usable again")).isTrue();
    }

    @Test
    @DisplayName("moving grants_valid_after later does not claim to revive families")
    void movingLaterDoesNotRevive() {
        ClientEntry later = entry(NO_MODE, Stated.absent(), Stated.absent(), Stated.of(T.plusSeconds(60)));
        assertThat(warns(plan(declaring(later), DEFAULT, storing(CONFIDENTIAL)), "become usable again")).isFalse();
    }

    @Test
    @DisplayName("a grants_valid_after equal to the stored one writes nothing")
    void sameGrantsValidAfterWritesNothing() {
        ClientEntry same = entry(NO_MODE, Stated.absent(), Stated.absent(), Stated.of(T));
        assertThat(plan(declaring(same), DEFAULT, storing(CONFIDENTIAL)).clients()).isEmpty();
    }

    // ---------------------------------------------------------------- only a stated value writes

    @Test
    @DisplayName("a client entry that states nothing writes nothing")
    void statingNothingWritesNothing() {
        ClientEntry nothing = entry(NO_MODE, Stated.absent(), Stated.absent(), Stated.absent());
        assertThat(plan(declaring(nothing), DEFAULT, storing(CONFIDENTIAL)).clients()).isEmpty();
    }

    @Test
    @DisplayName("a change names only the columns that differ")
    void changeNamesOnlyDifferingColumns() {
        ClientEntry both = entry(Stated.of(SenderConstraint.DPOP), Stated.of(List.of("https://c")),
                Stated.absent(), Stated.absent());
        assertThat(plan(declaring(both), DEFAULT, storing(CONFIDENTIAL)).clients()).singleElement()
                .satisfies(change -> {
                    assertThat(change.senderConstraint().stated()).isFalse();
                    assertThat(change.userAudiences().stated()).isTrue();
                });
    }

    // ---------------------------------------------------------------- creating a client

    private static final String WORKLOAD_ISSUER = "https://workloads.example";
    private static final String PUBLIC_JWKS =
            "{\"keys\":[{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"x-coordinate\",\"y\":\"y-coordinate\"}]}";

    /** A store where the tenant is registered and the declared client does not exist. */
    private static final Store NO_CLIENT = new Fake(NONE_APPLIED, Optional.of(SecurityProfile.STANDARD), Optional.empty());

    private static Registration registration(ClientAuthMethod method, List<String> grants, List<String> scopes,
            List<String> audiences, String issuer, String subject, String jwks) {
        return new Registration(Stated.of(method), Stated.of(grants), Stated.of(scopes), Stated.of(audiences),
                issuer == null ? Stated.absent() : Stated.of(issuer),
                subject == null ? Stated.absent() : Stated.of(subject),
                jwks == null ? Stated.absent() : Stated.of(jwks));
    }

    /** A gateway that authenticates by its platform's workload identity, for client_credentials. */
    private static Registration workload() {
        return registration(ClientAuthMethod.WORKLOAD_IDENTITY, List.of("client_credentials"),
                List.of("orders.read"), List.of("https://orders.example"), WORKLOAD_ISSUER, "gateway", null);
    }

    private static ClientEntry creating(SenderConstraint mode, Registration registration) {
        return new ClientEntry(TENANT, BASELINE, "gateway", mode == null ? NO_MODE : Stated.of(mode),
                Stated.absent(), Stated.absent(), Stated.absent(), registration);
    }

    private static ClientEntry creating(Registration registration) {
        return creating(SenderConstraint.DPOP, registration);
    }

    private static Registration with(Registration base, java.util.function.UnaryOperator<Registration> change) {
        return change.apply(base);
    }

    @Test
    @DisplayName("a declared client that does not exist, with a registration, is created with every declared value")
    void missingClientWithARegistrationIsCreated() {
        Plan plan = plan(declaring(creating(workload())), DEFAULT, NO_CLIENT);
        assertThat(plan.clients()).isEmpty();
        assertThat(plan.creations()).singleElement().satisfies(created -> {
            assertThat(created.authMethod()).isEqualTo(ClientAuthMethod.WORKLOAD_IDENTITY);
            assertThat(created.senderConstraint()).isEqualTo(SenderConstraint.DPOP);
            assertThat(created.grants()).containsExactly("client_credentials");
            assertThat(created.scopes()).containsExactly("orders.read");
            assertThat(created.audiences()).containsExactly("https://orders.example");
            assertThat(created.assertionIssuer()).isEqualTo(WORKLOAD_ISSUER);
            assertThat(created.assertionSubject()).isEqualTo("gateway");
            assertThat(created.jwks()).isNull();
            assertThat(created.userAudiences()).isEmpty();
        });
        assertThat(plan.events()).anyMatch(e -> !e.warning() && e.message().contains("created"));
    }

    @Test
    @DisplayName("a private_key_jwt client is created with its declared key set")
    void keyedClientIsCreated() {
        Registration keyed = registration(ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"), List.of(),
                List.of("https://orders.example"), null, null, PUBLIC_JWKS);
        assertThat(plan(declaring(creating(keyed)), DEFAULT, NO_CLIENT).creations()).singleElement()
                .satisfies(created -> assertThat(created.jwks()).isEqualTo(PUBLIC_JWKS));
    }

    @Test
    @DisplayName("a client is created in a tenant the same declaration registers")
    void creationInATenantDeclaredAlongside() {
        SecurityDeclaration declaration = new SecurityDeclaration(5,
                List.of(new TenantEntry(TENANT, SecurityProfile.STANDARD)), List.of(creating(workload())));
        Plan plan = plan(declaration, DEFAULT, new Fake(NONE_APPLIED, Optional.empty(), Optional.empty()));
        assertThat(plan.tenants()).hasSize(1);
        assertThat(plan.creations()).hasSize(1);
    }

    @Test
    @DisplayName("a client is never created in a tenant that is not registered")
    void creationInAnUnregisteredTenantFails() {
        assertThatThrownBy(() -> plan(declaring(creating(workload())), DEFAULT,
                new Fake(NONE_APPLIED, Optional.empty(), Optional.empty())))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("not registered");
    }

    @Test
    @DisplayName("a lower revision creates nothing")
    void lowerRevisionCreatesNothing() {
        Store applied = new Fake(new Applied(6, null), Optional.of(SecurityProfile.STANDARD), Optional.empty());
        Plan plan = plan(declaring(creating(workload())), DEFAULT, applied);
        assertThat(plan.appliesNothing()).isTrue();
        assertThat(plan.creations()).isEmpty();
    }

    /** A registration a creation refuses, and the fragment of the refusal. */
    static Stream<Arguments> refusedCreations() {
        Registration w = workload();
        return Stream.of(
                Arguments.of("a secret authentication method", creating(with(w, r -> new Registration(
                        Stated.of(ClientAuthMethod.CLIENT_SECRET_BASIC), r.grants(), r.scopes(), r.audiences(),
                        Stated.absent(), Stated.absent(), Stated.absent()))), "secret"),
                Arguments.of("client_secret_post", creating(with(w, r -> new Registration(
                        Stated.of(ClientAuthMethod.CLIENT_SECRET_POST), r.grants(), r.scopes(), r.audiences(),
                        Stated.absent(), Stated.absent(), Stated.absent()))), "secret"),
                Arguments.of("mTLS client authentication", creating(with(w, r -> new Registration(
                        Stated.of(ClientAuthMethod.MTLS), r.grants(), r.scopes(), r.audiences(),
                        Stated.absent(), Stated.absent(), Stated.absent()))), "private_key_jwt or workload_identity"),
                Arguments.of("no auth_method", creating(with(w, r -> new Registration(Stated.absent(), r.grants(),
                        r.scopes(), r.audiences(), r.assertionIssuer(), r.assertionSubject(), r.jwks()))),
                        "names no auth_method"),
                Arguments.of("no sender_constraint", creating(null, w), "names no sender_constraint"),
                Arguments.of("no grants", creating(with(w, r -> new Registration(r.authMethod(), Stated.absent(),
                        r.scopes(), r.audiences(), r.assertionIssuer(), r.assertionSubject(), r.jwks()))),
                        "names no grants"),
                Arguments.of("an empty grant list", creating(with(w, r -> new Registration(r.authMethod(),
                        Stated.of(List.of()), r.scopes(), r.audiences(), r.assertionIssuer(), r.assertionSubject(),
                        r.jwks()))), "names no grants"),
                Arguments.of("a grant the declaration cannot configure", creating(with(w, r -> new Registration(
                        r.authMethod(), Stated.of(List.of("authorization_code")), r.scopes(), r.audiences(),
                        r.assertionIssuer(), r.assertionSubject(), r.jwks()))), "grants may hold only"),
                Arguments.of("a scope that is not a scope token", creating(with(w, r -> new Registration(
                        r.authMethod(), r.grants(), Stated.of(List.of("orders read\"")), r.audiences(),
                        r.assertionIssuer(), r.assertionSubject(), r.jwks()))), "scope token"),
                Arguments.of("an empty scope", creating(with(w, r -> new Registration(r.authMethod(), r.grants(),
                        Stated.of(List.of("")), r.audiences(), r.assertionIssuer(), r.assertionSubject(), r.jwks()))),
                        "scope token"),
                Arguments.of("an audience that is not an absolute URI", creating(with(w, r -> new Registration(
                        r.authMethod(), r.grants(), r.scopes(), Stated.of(List.of("orders")), r.assertionIssuer(),
                        r.assertionSubject(), r.jwks()))), "audiences"),
                Arguments.of("the issuer as an audience", creating(with(w, r -> new Registration(r.authMethod(),
                        r.grants(), r.scopes(), Stated.of(List.of(ISSUER)), r.assertionIssuer(), r.assertionSubject(),
                        r.jwks()))), "issuer"),
                Arguments.of("a workload client without its subject", creating(with(w, r -> new Registration(
                        r.authMethod(), r.grants(), r.scopes(), r.audiences(), r.assertionIssuer(), Stated.absent(),
                        r.jwks()))), "assertion_subject"),
                Arguments.of("a workload client with a key set", creating(with(w, r -> new Registration(
                        r.authMethod(), r.grants(), r.scopes(), r.audiences(), r.assertionIssuer(),
                        r.assertionSubject(), Stated.of(PUBLIC_JWKS)))), "holds no jwks"),
                Arguments.of("a subject with surrounding white space", creating(with(w, r -> new Registration(
                        r.authMethod(), r.grants(), r.scopes(), r.audiences(), r.assertionIssuer(),
                        Stated.of(" gateway"), r.jwks()))), "white space"),
                Arguments.of("a private_key_jwt client without a key set", creating(registration(
                        ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"), List.of(), List.of(), null,
                        null, null)), "created with its jwks"),
                Arguments.of("a private_key_jwt client with a workload identity", creating(registration(
                        ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"), List.of(), List.of(),
                        WORKLOAD_ISSUER, "gateway", PUBLIC_JWKS)), "only a workload_identity client"),
                Arguments.of("a key set holding a private key", creating(registration(
                        ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"), List.of(), List.of(), null,
                        null, "{\"keys\":[{\"kty\":\"EC\",\"d\":\"private\"}]}")), "private"),
                Arguments.of("a key set with no key", creating(registration(ClientAuthMethod.PRIVATE_KEY_JWT,
                        List.of("client_credentials"), List.of(), List.of(), null, null, "{\"keys\":[]}")),
                        "1 to 10 keys"),
                Arguments.of("none for a workload client", creating(SenderConstraint.NONE, w), "may not hold"),
                Arguments.of("mtls where no certificate is believed", creating(SenderConstraint.MTLS,
                        registration(ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"), List.of(),
                                List.of(), null, null, PUBLIC_JWKS)), "believes"),
                Arguments.of("none where unbound clients are not allowed", creating(SenderConstraint.NONE,
                        registration(ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"), List.of(),
                                List.of(), null, null, PUBLIC_JWKS)), "allow-unbound-clients"));
    }

    @ParameterizedTest(name = "creating a client with {0} fails startup")
    @MethodSource("refusedCreations")
    void refusedCreationFailsStartup(String name, ClientEntry entry, String fragment) {
        assertThatThrownBy(() -> plan(declaring(entry), DEFAULT, NO_CLIENT))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(fragment);
    }

    @Test
    @DisplayName("a refused registration fails startup even for a client that exists")
    void refusedRegistrationFailsForAnExistingClient() {
        ClientEntry secretMethod = creating(new Registration(Stated.of(ClientAuthMethod.CLIENT_SECRET_BASIC),
                Stated.absent(), Stated.absent(), Stated.absent(), Stated.absent(), Stated.absent(), Stated.absent()));
        assertThatThrownBy(() -> plan(declaring(secretMethod), DEFAULT, storing(CONFIDENTIAL)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("secret");
    }

    private static final StoredClient CREATED_WORKLOAD = new StoredClient(false, ClientAuthMethod.WORKLOAD_IDENTITY,
            SenderConstraint.DPOP, List.of(), null, null, new Registered(List.of("client_credentials"),
                    List.of("orders.read"), List.of("https://orders.example"), WORKLOAD_ISSUER, "gateway", null));

    @Test
    @DisplayName("a declared client that exists with the declared registration is not created again, and nothing is written")
    void existingClientWithTheSameRegistrationWritesNothing() {
        Plan plan = plan(declaring(creating(workload())), DEFAULT, storing(CREATED_WORKLOAD));
        assertThat(plan.creations()).isEmpty();
        assertThat(plan.clients()).isEmpty();
    }

    @Test
    @DisplayName("a declared client that exists is updated in the columns of D5, never re-created")
    void existingClientIsUpdatedNotReplaced() {
        Plan plan = plan(declaring(creating(SenderConstraint.MTLS, workload())), CERTIFICATES, storing(CREATED_WORKLOAD));
        assertThat(plan.creations()).isEmpty();
        assertThat(plan.clients()).singleElement()
                .satisfies(change -> assertThat(change.senderConstraint().value()).isEqualTo(SenderConstraint.MTLS));
    }

    @Test
    @DisplayName("a key set compares by content, not by the order of its members")
    void keySetComparesByContent() {
        StoredClient keyed = new StoredClient(false, ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.DPOP, List.of(),
                null, null, new Registered(List.of("client_credentials"), List.of(), List.of(), null, null,
                        "{\"keys\": [{\"x\": \"x-coordinate\", \"y\": \"y-coordinate\", \"crv\": \"P-256\","
                                + " \"kty\": \"EC\"}]}"));
        Registration declared = registration(ClientAuthMethod.PRIVATE_KEY_JWT, List.of("client_credentials"),
                List.of(), List.of(), null, null, PUBLIC_JWKS);
        assertThat(plan(declaring(creating(declared)), DEFAULT, storing(keyed)).clients()).isEmpty();
    }

    /** A registration value that differs from the stored client's, and the column the refusal names. */
    static Stream<Arguments> replacingRegistrations() {
        Registration w = workload();
        return Stream.of(
                Arguments.of(new Registration(w.authMethod(), w.grants(), Stated.of(List.of("orders.write")),
                        w.audiences(), w.assertionIssuer(), w.assertionSubject(), w.jwks()), "scopes"),
                Arguments.of(new Registration(w.authMethod(), w.grants(), w.scopes(),
                        Stated.of(List.of("https://billing.example")), w.assertionIssuer(), w.assertionSubject(),
                        w.jwks()), "audiences"),
                Arguments.of(new Registration(w.authMethod(), w.grants(), w.scopes(), w.audiences(),
                        w.assertionIssuer(), Stated.of("someone-else"), w.jwks()), "assertion_subject"),
                Arguments.of(new Registration(Stated.of(ClientAuthMethod.PRIVATE_KEY_JWT), w.grants(), w.scopes(),
                        w.audiences(), Stated.absent(), Stated.absent(), Stated.of(PUBLIC_JWKS)), "auth_method"));
    }

    @ParameterizedTest(name = "a declared {1} that differs from the stored client fails startup")
    @MethodSource("replacingRegistrations")
    void differingRegistrationFailsStartup(Registration declared, String column) {
        assertThatThrownBy(() -> plan(declaring(creating(declared)), DEFAULT, storing(CREATED_WORKLOAD)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(column)
                .hasMessageContaining("never replaced");
    }

    // ---------------------------------------------------------------- completeness guard

    /** The kinds of stored client a mode may be declared for: public, and each authentication method. */
    private static Stream<StoredClient> everyKindOfClient() {
        return Stream.concat(
                Stream.of(new StoredClient(true, null, SenderConstraint.DPOP, List.of(), null, null, NOTHING)),
                java.util.Arrays.stream(ClientAuthMethod.values()).map(method -> new StoredClient(
                        false, method, SenderConstraint.DPOP, List.of(), null, null, NOTHING)));
    }

    /**
     * Whether the rules refuse {@code mode} for the client, written out separately from the planner.
     * The switches have no default branch, so a new mode or method does not compile until it is
     * classified here, and the test below then holds the planner to it.
     */
    private static boolean refusedByTheRules(SenderConstraint mode, StoredClient client, Policy policy) {
        boolean wrongForTheClient = client.publicClient()
                ? mode != SenderConstraint.DPOP
                : switch (client.authMethod()) {
                    case MTLS -> mode != SenderConstraint.MTLS;
                    case WORKLOAD_IDENTITY -> mode == SenderConstraint.NONE;
                    case PRIVATE_KEY_JWT, CLIENT_SECRET_BASIC, CLIENT_SECRET_POST -> false;
                };
        boolean wrongForTheDeployment = switch (mode) {
            case DPOP -> false;
            case MTLS -> !policy.certificatesBelieved();
            case NONE -> !policy.allowUnboundClients();
        };
        return wrongForTheClient || wrongForTheDeployment;
    }

    @Test
    @DisplayName("every mode, kind of client and deployment setting is classified, and the planner agrees")
    void everyCombinationIsClassified() {
        List<String> disagreements = new java.util.ArrayList<>();
        int combinations = 0;
        for (SenderConstraint mode : SenderConstraint.values()) {
            for (StoredClient client : (Iterable<StoredClient>) everyKindOfClient()::iterator) {
                for (boolean certificates : new boolean[] {false, true}) {
                    for (boolean unbound : new boolean[] {false, true}) {
                        Policy policy = new Policy(SecurityProfile.STANDARD, unbound, certificates, ISSUER);
                        // The stored mode differs from the declared one, so the declaration always plans a change.
                        StoredClient stored = new StoredClient(client.publicClient(), client.authMethod(),
                                mode == SenderConstraint.DPOP ? SenderConstraint.NONE : SenderConstraint.DPOP,
                                List.of(), null, null, NOTHING);
                        boolean planned;
                        try {
                            planned = !plan(declaring(modeOnly(mode)), policy, storing(stored)).clients().isEmpty();
                        } catch (IllegalStateException refused) {
                            planned = false;
                        }
                        combinations++;
                        if (planned == refusedByTheRules(mode, client, policy)) {
                            disagreements.add(mode + " / " + (client.publicClient() ? "public" : client.authMethod())
                                    + " / certificates=" + certificates + " / unbound=" + unbound);
                        }
                    }
                }
            }
        }
        assertThat(combinations).isEqualTo(SenderConstraint.values().length
                * (ClientAuthMethod.values().length + 1) * 4);
        assertThat(disagreements).isEmpty();
    }

    // ---------------------------------------------------------------- a realm's scope catalogue

    private static final ScopeCatalogue ORDERS = ScopeCatalogue.declared(List.of("openid", "orders.read"));

    private static TenantEntry catalogue(List<String> scopes) {
        return new TenantEntry(TENANT, SecurityProfile.STANDARD, Stated.of(scopes));
    }

    private static SecurityDeclaration declaringCatalogue(List<String> scopes, ClientEntry... clients) {
        return new SecurityDeclaration(5, List.of(catalogue(scopes)), List.of(clients));
    }

    private static Fake registered(ScopeCatalogue stored, HeldScope... held) {
        return new Fake(NONE_APPLIED, Optional.of(SecurityProfile.STANDARD), Optional.empty(), stored, List.of(held));
    }

    @Test
    @DisplayName("a declared catalogue is written on a registered tenant, and on one the declaration registers")
    void catalogueIsWritten() {
        Plan plan = plan(declaringCatalogue(List.of("openid", "orders.read")), DEFAULT,
                registered(ScopeCatalogue.NOT_DECLARED));
        assertThat(plan.tenants()).singleElement().satisfies(change -> {
            assertThat(change.insert()).isFalse();
            assertThat(change.scopes()).isEqualTo(Stated.of(ORDERS));
        });

        Plan inserted = plan(declaringCatalogue(List.of("openid", "orders.read")), DEFAULT,
                new Fake(NONE_APPLIED, Optional.empty(), Optional.empty()));
        assertThat(inserted.tenants()).singleElement().satisfies(change -> {
            assertThat(change.insert()).isTrue();
            assertThat(change.scopes()).isEqualTo(Stated.of(ORDERS));
        });
    }

    @Test
    @DisplayName("the stored catalogue declared again, in any order, writes nothing")
    void sameCatalogueWritesNothing() {
        assertThat(plan(declaringCatalogue(List.of("orders.read", "openid")), DEFAULT, registered(ORDERS)).tenants())
                .isEmpty();
    }

    @Test
    @DisplayName("an entry without scopes leaves the stored catalogue as it is")
    void absentCatalogueLeavesTheStoredOne() {
        assertThat(plan(tenant(SecurityProfile.STANDARD), DEFAULT, registered(ORDERS)).tenants()).isEmpty();
    }

    @Test
    @DisplayName("scopes: null clears a stored catalogue, with a warning")
    void nullClearsTheCatalogue() {
        Plan plan = plan(new SecurityDeclaration(5, List.of(new TenantEntry(TENANT, SecurityProfile.STANDARD,
                Stated.of(null))), List.of()), DEFAULT, registered(ORDERS));
        assertThat(plan.tenants()).singleElement().satisfies(change ->
                assertThat(change.scopes()).isEqualTo(Stated.of(ScopeCatalogue.NOT_DECLARED)));
        assertThat(warns(plan, "scope catalogue cleared")).isTrue();
    }

    static Stream<Arguments> refusedCatalogues() {
        return Stream.of(
                Arguments.of(List.of(), "openid"),
                Arguments.of(List.of("orders.read"), "openid"),
                Arguments.of(List.of("openid", "has space"), "RFC 6749"),
                Arguments.of(List.of("openid", "quo\"te"), "RFC 6749"));
    }

    @ParameterizedTest
    @MethodSource("refusedCatalogues")
    @DisplayName("a catalogue that is not RFC 6749 scope tokens holding openid fails startup")
    void refusedCatalogueFailsStartup(List<String> scopes, String fragment) {
        assertThatThrownBy(() -> plan(declaringCatalogue(scopes), DEFAULT, registered(ScopeCatalogue.NOT_DECLARED)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining(fragment);
    }

    @Test
    @DisplayName("a catalogue that leaves out a scope a client of the realm holds fails startup")
    void catalogueNeverOrphansAClientScope() {
        Store store = registered(ScopeCatalogue.NOT_DECLARED,
                new HeldScope(BASELINE, "web", "openid"), new HeldScope(BASELINE, "web", "profile"));
        assertThatThrownBy(() -> plan(declaringCatalogue(List.of("openid", "orders.read")), DEFAULT, store))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("leaves out profile")
                .hasMessageContaining("client web");
        assertThat(plan(declaringCatalogue(List.of("openid", "profile")), DEFAULT, store).tenants()).hasSize(1);
    }

    @Test
    @DisplayName("a created client's scope outside the declared catalogue fails startup")
    void creationOutsideTheDeclaredCatalogueFails() {
        assertThatThrownBy(() -> plan(declaringCatalogue(List.of("openid", "billing.read"), creating(workload())),
                DEFAULT, registered(ScopeCatalogue.NOT_DECLARED)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("scopes holds orders.read")
                .hasMessageContaining("scope catalogue");
        assertThat(plan(declaringCatalogue(List.of("openid", "orders.read"), creating(workload())), DEFAULT,
                registered(ScopeCatalogue.NOT_DECLARED)).creations()).hasSize(1);
    }

    @Test
    @DisplayName("a created client's scope outside the stored catalogue fails startup")
    void creationOutsideTheStoredCatalogueFails() {
        Store billing = registered(ScopeCatalogue.declared(List.of("openid", "billing.read")));
        assertThatThrownBy(() -> plan(declaring(creating(workload())), DEFAULT, billing))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("scopes holds orders.read");
        assertThat(plan(declaring(creating(workload())), DEFAULT, registered(ORDERS)).creations()).hasSize(1);
    }

    @Test
    @DisplayName("with no catalogue declared, a created client's scope tokens are not bounded further")
    void creationWithNoCatalogue() {
        assertThat(plan(declaring(creating(workload())), DEFAULT, NO_CLIENT).creations()).hasSize(1);
    }

    private static final Policy OFFERING_ORDERS = new Policy(SecurityProfile.STANDARD, false, false, ISSUER,
            ScopeCatalogue.declared(List.of("openid", "profile", "orders.read")));

    @Test
    @DisplayName("a realm's catalogue only narrows the installation's set: a scope outside it fails startup")
    void catalogueOutsideTheInstallationSetFails() {
        assertThatThrownBy(() -> plan(declaringCatalogue(List.of("openid", "billing.read")), OFFERING_ORDERS,
                registered(ScopeCatalogue.NOT_DECLARED)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("scopes holds billing.read").hasMessageContaining("iam.oidc.scopes-offered");
        assertThat(plan(declaringCatalogue(List.of("openid", "orders.read")), OFFERING_ORDERS,
                registered(ScopeCatalogue.NOT_DECLARED)).tenants()).hasSize(1);
    }

    @Test
    @DisplayName("a created client's scope must be offered by the installation and its realm both")
    void creationBoundedByInstanceAndRealm() {
        Policy billingOnly = new Policy(SecurityProfile.STANDARD, false, false, ISSUER,
                ScopeCatalogue.declared(List.of("openid", "billing.read")));
        assertThatThrownBy(() -> plan(declaring(creating(workload())), billingOnly, NO_CLIENT))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("scopes holds orders.read");
        assertThat(plan(declaring(creating(workload())), OFFERING_ORDERS, NO_CLIENT).creations()).hasSize(1);
        assertThatThrownBy(() -> plan(declaring(creating(workload())), OFFERING_ORDERS,
                registered(ScopeCatalogue.declared(List.of("openid", "profile")))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("scopes holds orders.read");
    }
}
