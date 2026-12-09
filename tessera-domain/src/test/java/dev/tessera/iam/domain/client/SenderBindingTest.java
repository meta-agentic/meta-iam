// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.domain.client;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.domain.client.SenderBinding.Decision;
import dev.tessera.iam.domain.client.SenderBinding.Deployment;
import dev.tessera.iam.domain.client.SenderBinding.Presented;
import dev.tessera.iam.domain.client.SenderBinding.Refusal;
import dev.tessera.iam.domain.client.grant.AuthorizationCode;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import dev.tessera.iam.domain.tenancy.TenantId;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * {@link SenderBinding#decide}, one case per row of ADR-IAM-009's rule table and per failure under
 * it. Each case is one input and one expected decision.
 */
@DisplayName("SenderBinding — the one binding decision for every grant (ADR-IAM-009 D1)")
class SenderBindingTest {

    private static final RealmKey REALM = new RealmKey(TenantId.generate(), new BaselineId(new UUID(0L, 0L)));
    private static final String THUMB = "ureRCzB9LMVCbnN1t6K0PapuPDcDttrim5GO3cpHLzs";

    @ParameterizedTest(name = "trust header {0}, single-tenant {1}: certificates believed = {2}")
    @org.junit.jupiter.params.provider.CsvSource({"false,false,false", "false,true,false", "true,true,false", "true,false,true"})
    @DisplayName("the client certificate is believed only with the trust switch on and no fixed tenant")
    void certificatesBelieved(boolean trustHeader, boolean singleTenant, boolean believed) {
        assertThat(SenderBinding.certificatesBelieved(trustHeader, singleTenant)).isEqualTo(believed);
    }

    private static final SecurityProfile STANDARD = SecurityProfile.STANDARD;
    private static final SecurityProfile FAPI2 = SecurityProfile.FAPI2;

    private static final Deployment BELIEVED = new Deployment(true, false);
    private static final Deployment NOT_BELIEVED = new Deployment(false, false);
    private static final Deployment UNBOUND_ALLOWED = new Deployment(false, true);
    private static final Deployment BOTH = new Deployment(true, true);

    private static final Presented PROOF = new Presented(true, null);
    private static final Presented CERT = new Presented(false, THUMB);
    private static final Presented PROOF_AND_CERT = new Presented(true, THUMB);
    private static final Presented NOTHING = new Presented(false, null);

    private static final Decision PROVE = new Decision.ProveDpop();
    private static final Decision BIND = new Decision.BindCertificate(THUMB);
    private static final Decision UNBOUND = new Decision.Unbound();

    record Case(String name, SecurityProfile profile, Client client, Deployment deployment, Presented presented,
            Decision expected) {

        @Override
        public String toString() {
            return name;
        }
    }

    static Stream<Case> table() {
        return Stream.of(
                // Row 1: public client, dpop, standard.
                new Case("1 public: proof is proven", STANDARD, publicClient(), NOT_BELIEVED, PROOF, PROVE),
                new Case("1 public: no proof", STANDARD, publicClient(), NOT_BELIEVED, NOTHING,
                        refused(Refusal.MISSING_DPOP_PROOF)),
                new Case("1 public: a certificate does not replace the proof", STANDARD, publicClient(), BELIEVED,
                        CERT, refused(Refusal.MISSING_DPOP_PROOF)),
                // Row 2: private_key_jwt, dpop, both profiles.
                new Case("2 key dpop standard: proof is proven", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.DPOP), NOT_BELIEVED, PROOF, PROVE),
                new Case("2 key dpop fapi2: proof is proven", FAPI2,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.DPOP), NOT_BELIEVED, PROOF, PROVE),
                new Case("2 key dpop: a believed certificate does not replace the proof", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.DPOP), BELIEVED, CERT,
                        refused(Refusal.MISSING_DPOP_PROOF)),
                // Row 3: private_key_jwt, mtls, both profiles.
                new Case("3 key mtls standard: certificate binds", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.MTLS), BELIEVED, CERT, BIND),
                new Case("3 key mtls fapi2: certificate binds", FAPI2,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.MTLS), BELIEVED, CERT, BIND),
                new Case("3 key mtls: a proof is ignored", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.MTLS), BELIEVED, PROOF_AND_CERT, BIND),
                new Case("3 key mtls: no certificate", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.MTLS), BELIEVED, PROOF,
                        refused(Refusal.MISSING_CERTIFICATE)),
                new Case("3 key mtls: certificate not believed", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.MTLS), NOT_BELIEVED, CERT,
                        refused(Refusal.CERTIFICATE_NOT_BELIEVED)),
                // Row 4: secret, dpop or mtls, standard.
                new Case("4 secret dpop: proof is proven", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.DPOP), NOT_BELIEVED, PROOF,
                        PROVE),
                new Case("4 secret dpop: no proof", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_POST, SenderConstraint.DPOP), NOT_BELIEVED, NOTHING,
                        refused(Refusal.MISSING_DPOP_PROOF)),
                new Case("4 secret mtls: certificate binds", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.MTLS), BELIEVED, CERT, BIND),
                new Case("4 secret mtls: certificate not believed", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.MTLS), UNBOUND_ALLOWED, CERT,
                        refused(Refusal.CERTIFICATE_NOT_BELIEVED)),
                // Row 5: key or secret, none, standard, allowed by the deployment.
                new Case("5 secret none allowed: unbound", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.NONE), UNBOUND_ALLOWED,
                        NOTHING, UNBOUND),
                new Case("5 key none allowed: a proof is ignored", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.NONE), UNBOUND_ALLOWED, PROOF,
                        UNBOUND),
                new Case("5 none while the deployment does not allow it", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.NONE), BELIEVED, NOTHING,
                        refused(Refusal.UNBOUND_NOT_ALLOWED)),
                new Case("5 none under fapi2, even where allowed", FAPI2,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.NONE), UNBOUND_ALLOWED, NOTHING,
                        refused(Refusal.UNBOUND_NOT_ALLOWED)),
                // Row 6: an mTLS-authenticated client holds mtls only.
                new Case("6 mtls client: certificate binds", STANDARD,
                        confidential(ClientAuthMethod.MTLS, SenderConstraint.MTLS), BELIEVED, CERT, BIND),
                new Case("6 mtls client: certificate not believed", STANDARD,
                        confidential(ClientAuthMethod.MTLS, SenderConstraint.MTLS), NOT_BELIEVED, CERT,
                        refused(Refusal.CERTIFICATE_NOT_BELIEVED)),
                // Row 7: workload identity, dpop or mtls.
                new Case("7 workload dpop: proof is proven", STANDARD,
                        confidential(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.DPOP), NOT_BELIEVED, PROOF,
                        PROVE),
                new Case("7 workload mtls: certificate binds", FAPI2,
                        confidential(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.MTLS), BELIEVED, CERT, BIND),
                new Case("7 workload dpop: no proof", STANDARD,
                        confidential(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.DPOP), NOT_BELIEVED, NOTHING,
                        refused(Refusal.MISSING_DPOP_PROOF)),
                // The most permissive deployment, certificates believed and unbound clients allowed: the
                // client's mode still decides, and nothing the request presents selects another.
                new Case("permissive 1 public: a believed certificate does not replace the proof", STANDARD,
                        publicClient(), BOTH, CERT, refused(Refusal.MISSING_DPOP_PROOF)),
                new Case("permissive 2 key dpop: no proof is not unbound", STANDARD,
                        confidential(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.DPOP), BOTH, NOTHING,
                        refused(Refusal.MISSING_DPOP_PROOF)),
                new Case("permissive 4 secret dpop: a believed certificate does not replace the proof", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_POST, SenderConstraint.DPOP), BOTH, CERT,
                        refused(Refusal.MISSING_DPOP_PROOF)),
                new Case("permissive 4 secret mtls: no certificate is not unbound", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.MTLS), BOTH, NOTHING,
                        refused(Refusal.MISSING_CERTIFICATE)),
                new Case("permissive 5 secret none: a believed certificate binds nothing", STANDARD,
                        confidential(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.NONE), BOTH, PROOF_AND_CERT,
                        UNBOUND),
                new Case("permissive 5 none under fapi2", FAPI2,
                        confidential(ClientAuthMethod.CLIENT_SECRET_POST, SenderConstraint.NONE), BOTH, NOTHING,
                        refused(Refusal.UNBOUND_NOT_ALLOWED)),
                new Case("permissive 6 mtls client: certificate binds", STANDARD,
                        confidential(ClientAuthMethod.MTLS, SenderConstraint.MTLS), BOTH, PROOF_AND_CERT, BIND),
                new Case("permissive 7 workload dpop: a believed certificate does not replace the proof", STANDARD,
                        confidential(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.DPOP), BOTH, CERT,
                        refused(Refusal.MISSING_DPOP_PROOF)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("table")
    @DisplayName("each row of the rule table")
    void decides(Case row) {
        assertThat(SenderBinding.decide(row.profile(), row.client(), row.deployment(), row.presented()))
                .isEqualTo(row.expected());
    }

    @Test
    @DisplayName("the table covers every mode, profile, authentication method, deployment and refusal decided here")
    void tableCoversEveryValue() {
        List<Case> cases = table().toList();
        assertThat(cases.stream().map(Case::client).filter(ConfidentialClient.class::isInstance)
                .map(c -> ((ConfidentialClient) c).authMethod()).collect(Collectors.toSet()))
                .containsExactlyInAnyOrder(ClientAuthMethod.values());
        assertThat(cases.stream().map(Case::client).anyMatch(PublicClient.class::isInstance)).isTrue();
        assertThat(cases.stream().map(Case::deployment).collect(Collectors.toSet()))
                .containsExactlyInAnyOrder(NOT_BELIEVED, BELIEVED, UNBOUND_ALLOWED, BOTH);
        assertThat(cases.stream().map(c -> c.client().senderConstraint()).collect(Collectors.toSet()))
                .containsExactlyInAnyOrder(SenderConstraint.values());
        assertThat(cases.stream().map(Case::profile).collect(Collectors.toSet()))
                .containsExactlyInAnyOrder(SecurityProfile.values());
        Set<Refusal> decidedHere = Arrays.stream(Refusal.values())
                .filter(refusal -> refusal != Refusal.INVALID_DPOP_PROOF)
                .collect(Collectors.toSet());
        assertThat(cases.stream().map(Case::expected).filter(Decision.Refused.class::isInstance)
                .map(d -> ((Decision.Refused) d).refusal()).collect(Collectors.toSet()))
                .isEqualTo(decidedHere);
    }

    @Test
    @DisplayName("a blank thumbprint is no certificate")
    void blankThumbprintIsNone() {
        assertThat(new Presented(false, " ").certificateThumbprint()).isNull();
    }

    private static Decision refused(Refusal refusal) {
        return new Decision.Refused(refusal);
    }

    private static PublicClient publicClient() {
        return new PublicClient(new ClientId(UUID.randomUUID()), REALM, Set.of(new AuthorizationCode()),
                Set.of("https://app.example/cb"));
    }

    private static ConfidentialClient confidential(ClientAuthMethod method, SenderConstraint mode) {
        return new ConfidentialClient(new ClientId(UUID.randomUUID()), REALM, Set.of(new AuthorizationCode()), method,
                Set.of(), Set.of(), Set.of(), List.of(), Set.of(), null, Set.of(), Set.of(), null, mode);
    }
}
