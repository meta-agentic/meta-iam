package dev.tessera.iam.adapter.persistence.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.ClientEntry;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.Stated;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclaration.TenantEntry;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Event;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Plan;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Policy;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Store;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.StoredClient;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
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

    private static final Policy DEFAULT = new Policy(SecurityProfile.STANDARD, false, false, ISSUER);
    private static final Policy UNBOUND_ALLOWED = new Policy(SecurityProfile.STANDARD, true, false, ISSUER);
    private static final Policy CERTIFICATES = new Policy(SecurityProfile.STANDARD, false, true, ISSUER);

    private static final StoredClient CONFIDENTIAL = new StoredClient(
            false, ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.DPOP, List.of("https://a", "https://b"),
            "https://me", T);

    /** A store with one tenant, one client and an optional applied revision. */
    private record Fake(OptionalLong revision, Optional<SecurityProfile> tenant, Optional<StoredClient> client)
            implements Store {

        @Override
        public Optional<SecurityProfile> profile(UUID id) {
            return tenant;
        }

        @Override
        public Optional<StoredClient> client(UUID id, UUID baseline, String clientId) {
            return client;
        }
    }

    private static Fake storing(StoredClient client) {
        return new Fake(OptionalLong.empty(), Optional.of(SecurityProfile.STANDARD), Optional.of(client));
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
        Store applied = new Fake(OptionalLong.of(6), Optional.of(SecurityProfile.STANDARD), Optional.of(CONFIDENTIAL));
        Plan plan = plan(declaring(modeOnly(SenderConstraint.MTLS)), CERTIFICATES, applied);
        assertThat(plan.appliesNothing()).isTrue();
        assertThat(plan.clients()).isEmpty();
        assertThat(plan.tenants()).isEmpty();
        assertThat(plan.events()).extracting(Event::warning).containsExactly(true);
    }

    @Test
    @DisplayName("the same revision is applied again, so a client created later gets its values")
    void sameRevisionIsApplied() {
        Store applied = new Fake(OptionalLong.of(5), Optional.of(SecurityProfile.STANDARD), Optional.of(CONFIDENTIAL));
        assertThat(plan(declaring(modeOnly(SenderConstraint.MTLS)), CERTIFICATES, applied).revision())
                .hasValue(5);
    }

    @Test
    @DisplayName("a higher revision is applied and becomes the stored one")
    void higherRevisionIsApplied() {
        Store applied = new Fake(OptionalLong.of(4), Optional.of(SecurityProfile.STANDARD), Optional.of(CONFIDENTIAL));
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
                new Fake(OptionalLong.empty(), Optional.empty(), Optional.empty()));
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
        Store onFapi2 = new Fake(OptionalLong.empty(), Optional.of(SecurityProfile.FAPI2), Optional.empty());
        Plan plan = plan(tenant(SecurityProfile.STANDARD), DEFAULT, onFapi2);
        assertThat(plan.tenants()).hasSize(1);
        assertThat(warns(plan, "lowered fapi2 -> standard")).isTrue();
    }

    // ---------------------------------------------------------------- client: a missing client

    @Test
    @DisplayName("a declared client that does not exist writes nothing and warns")
    void missingClientWritesNothing() {
        Plan plan = plan(declaring(modeOnly(SenderConstraint.DPOP)), DEFAULT,
                new Fake(OptionalLong.empty(), Optional.of(SecurityProfile.STANDARD), Optional.empty()));
        assertThat(plan.clients()).isEmpty();
        assertThat(warns(plan, "nothing set")).isTrue();
    }

    @Test
    @DisplayName("a bad audience fails startup even for a client that does not exist yet")
    void badAudienceFailsForAMissingClient() {
        Store none = new Fake(OptionalLong.empty(), Optional.of(SecurityProfile.STANDARD), Optional.empty());
        assertThatThrownBy(() -> plan(declaring(audiences("relative")), DEFAULT, none))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("user_audiences");
    }

    // ---------------------------------------------------------------- client: sender constraint

    /** Mode, stored client, policy and the fragment of the refusal. */
    static Stream<Arguments> refusedModes() {
        StoredClient publicClient = new StoredClient(
                true, null, SenderConstraint.DPOP, List.of(), null, null);
        StoredClient mtlsClient = new StoredClient(
                false, ClientAuthMethod.MTLS, SenderConstraint.MTLS, List.of(), null, null);
        StoredClient workload = new StoredClient(
                false, ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.DPOP, List.of(), null, null);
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
                false, ClientAuthMethod.MTLS, SenderConstraint.DPOP, List.of(), null, null);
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
        Store onFapi2 = new Fake(OptionalLong.empty(), Optional.of(SecurityProfile.FAPI2), Optional.of(CONFIDENTIAL));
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
                false, ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.NONE, List.of(), null, null);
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
}
