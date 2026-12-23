package dev.tessera.iam.application;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.application.port.in.ClientCredentialsUseCase.ClientCredentialsCommand;
import dev.tessera.iam.application.port.in.TokenUseCase.TokenResult;
import dev.tessera.iam.application.port.out.ClaimSourcePort;
import dev.tessera.iam.application.port.out.ClientAssertionVerifierPort;
import dev.tessera.iam.application.port.out.ClientAssertionVerifierPort.ReplayBudget;
import dev.tessera.iam.application.port.out.ClientKeySourcePort;
import dev.tessera.iam.application.port.out.ClientKeySourcePort.AssertionTrust;
import dev.tessera.iam.application.port.out.ClientRepositoryPort;
import dev.tessera.iam.application.port.out.ClientSecretVerifierPort;
import dev.tessera.iam.application.port.out.DpopProofValidatorPort;
import dev.tessera.iam.application.port.out.OpaqueIdentifierPort;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort;
import dev.tessera.iam.application.port.out.TokenSignerPort;
import dev.tessera.iam.domain.authcode.AuthorizationError;
import dev.tessera.iam.domain.authflow.ClaimContext;
import dev.tessera.iam.domain.authflow.Subject;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ClientId;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.ClientSecretPresentation;
import dev.tessera.iam.domain.client.PublicClient;
import dev.tessera.iam.domain.client.SenderBinding;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.grant.AuthorizationCode;
import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.client.grant.GrantType;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.TenantId;
import dev.tessera.iam.domain.token.ClaimSet;
import io.smallrye.mutiny.Uni;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("ClientCredentialsService — RFC 6749 §4.4 for tenant-bound confidential clients")
class ClientCredentialsServiceTest {

    private static final RealmKey TENANT_A = new RealmKey(TenantId.generate(), BaselineId.generate());
    private static final RealmKey TENANT_B = new RealmKey(TenantId.generate(), BaselineId.generate());
    private static final String ISSUER = "https://issuer.example";
    private static final String SECRET = "the-secret";
    private static final Instant NOW = Instant.parse("2026-10-21T10:00:00Z");
    private static final Duration TTL = Duration.ofMinutes(5);
    private static final Set<GrantType> CC = Set.of(new ClientCredentials());
    private static final String ORDERS = "https://orders.example";
    private static final String BILLING = "https://billing.example";
    /** The one audience most clients here are registered for. */
    private static final Set<String> AUDIENCES = Set.of(ORDERS);

    private final AtomicReference<ClaimSet> signed = new AtomicReference<>();
    private final AtomicInteger verifierCalls = new AtomicInteger();
    private static final ClientId KEYED = new ClientId(UUID.randomUUID());
    private static final ClientId WORKLOAD = new ClientId(UUID.randomUUID());
    private static final String GOOD_ASSERTION = "a-valid-assertion";
    /** Each key-source lookup, and the trust each assertion verification ran with. */
    private final List<ClientId> keyLookups = new ArrayList<>();
    private final List<AssertionTrust> assertionChecks = new ArrayList<>();
    private final List<ReplayBudget> assertionBudgets = new ArrayList<>();
    /** The tenant registry the grant reads; every tenant on standard with no catalogue unless a test says otherwise. */
    private ClientProfileCheck profiles = StandardProfiles.CHECK;

    /** Every client lives in tenant A only: the registry is realm-scoped like the real one. */
    private Map<String, Client> clientsOfTenantA() {
        Map<String, Client> clients = new java.util.HashMap<>(Map.of(
                "service", confidential("service", CC, new LinkedHashSet<>(List.of("orders.read", "orders.write")), AUDIENCES,
                        ClientAuthMethod.CLIENT_SECRET_POST),
                "code-only", confidential("code-only", Set.of(new AuthorizationCode()), Set.of("orders.read"),
                        AUDIENCES, ClientAuthMethod.CLIENT_SECRET_POST),
                "no-audience", confidential("no-audience", CC, Set.of("orders.read"), Set.of(),
                        ClientAuthMethod.CLIENT_SECRET_POST),
                "mtls-auth", confidential("mtls-auth", CC, Set.of("orders.read"), AUDIENCES, ClientAuthMethod.MTLS),
                "spa", new PublicClient(new ClientId(UUID.randomUUID()), TENANT_A, CC, Set.of()),
                "profile-service", confidential("profile-service", CC, Set.of("profile"), AUDIENCES,
                        ClientAuthMethod.CLIENT_SECRET_POST),
                "workload", new ConfidentialClient(WORKLOAD, TENANT_A, CC, ClientAuthMethod.WORKLOAD_IDENTITY, Set.of(),
                        Set.of("orders.read"), AUDIENCES, List.of(), Set.of(), null, Set.of(), Set.of(), null,
                        SenderConstraint.DPOP),
                "keyed", new ConfidentialClient(KEYED, TENANT_A, CC, ClientAuthMethod.PRIVATE_KEY_JWT, Set.of(),
                        Set.of("orders.read"), AUDIENCES, List.of(), Set.of(), null, Set.of(), Set.of(), null,
                        SenderConstraint.DPOP),
                "dpop-service", bound("dpop-service", SenderConstraint.DPOP),
                "mtls-service", bound("mtls-service", SenderConstraint.MTLS)));
        // Registered for two audiences, so rule A1 needs a resource to choose one.
        clients.put("multi-audience", confidential("multi-audience", CC, Set.of("orders.read"),
                new LinkedHashSet<>(List.of(ORDERS, BILLING)), ClientAuthMethod.CLIENT_SECRET_POST));
        return clients;
    }

    /**
     * A secret client declared {@code none}: the tests of everything but the binding run with unbound
     * clients allowed, so their tokens carry no {@code cnf}.
     */
    private static ConfidentialClient confidential(
            String key, Set<GrantType> grants, Set<String> scopes, Set<String> audiences, ClientAuthMethod auth) {
        return new ConfidentialClient(new ClientId(UUID.randomUUID()), TENANT_A, grants,
                auth, Set.of(), scopes, audiences, List.of("ops", "reader"), Set.of(), null, Set.of(), Set.of(), null,
                auth == ClientAuthMethod.MTLS ? SenderConstraint.MTLS : SenderConstraint.NONE);
    }

    private static ConfidentialClient bound(String key, SenderConstraint mode) {
        return new ConfidentialClient(new ClientId(UUID.randomUUID()), TENANT_A, CC, ClientAuthMethod.CLIENT_SECRET_POST,
                Set.of(), Set.of("orders.read"), AUDIENCES, List.of(), Set.of(), null, Set.of(), Set.of(), null, mode);
    }

    /** Certificates believed and unbound clients allowed: every mode is usable. */
    private static final SenderBinding.Deployment PERMISSIVE = new SenderBinding.Deployment(true, true);
    private static final String GOOD_PROOF = "a-valid-proof";
    private static final String JKT = "jkt-of-the-proof";
    private final List<SenderConstraintEventPort.Event> events = new ArrayList<>();

    private ClientRepositoryPort registry() {
        Map<String, Client> registry = clientsOfTenantA();
        return (realm, clientId) -> Uni.createFrom().item(realm.equals(TENANT_A) ? registry.get(clientId) : null);
    }

    private ClientCredentialsService service(SenderBinding.Deployment deployment) {
        return service(deployment, new RegisteredClientClaimSource(registry()));
    }

    private ClientCredentialsService service(SenderBinding.Deployment deployment, ClaimSourcePort claimSource) {
        ClientRepositoryPort clients = registry();
        // Like the Argon2 verifier: true only for a known confidential client and its secret.
        ClientSecretVerifierPort secrets = (realm, id, secret) -> {
            verifierCalls.incrementAndGet();
            return Uni.createFrom().item(!ClientSecretVerifierPort.isReserved(id.value()) && SECRET.equals(secret));
        };
        TokenSignerPort signer = (realm, typ, claims) -> {
            signed.set(claims);
            return Uni.createFrom().item("signed." + typ);
        };
        OpaqueIdentifierPort ids = new OpaqueIdentifierPort() {
            @Override
            public String newAuthorizationCode() {
                return "code";
            }

            @Override
            public String newTokenId() {
                return "jti-1";
            }

            @Override
            public String newRefreshToken() {
                return "refresh";
            }

            @Override
            public UUID newFamilyId() {
                return UUID.randomUUID();
            }

            @Override
            public String newSignInSecret() {
                return "fixed-sign-in-secret";
            }
        };
        // Like the key source and the JOSE verifier: only the keyed client has a trust, and only the
        // valid assertion verifies against it.
        ClientKeySourcePort keys = (realm, id) -> {
            keyLookups.add(id);
            return Uni.createFrom().item(KEYED.equals(id) ? new AssertionTrust("keyed", "keyed", "{\"keys\":[]}")
                    : WORKLOAD.equals(id) ? AssertionTrust.ofIssuer("https://platform.example", "sa-1") : null);
        };
        ClientAssertionVerifierPort assertions = (realm, trust, assertion, budget) -> {
            assertionChecks.add(trust);
            assertionBudgets.add(budget);
            return Uni.createFrom().item(trust != null && GOOD_ASSERTION.equals(assertion));
        };
        // Like the JOSE validator: only the one valid proof yields a thumbprint.
        DpopProofValidatorPort dpop = request -> Uni.createFrom().item(GOOD_PROOF.equals(request.proofJwt())
                ? new DpopProofValidatorPort.Result.Valid(JKT)
                : new DpopProofValidatorPort.Result.Invalid("bad proof"));
        SenderConstraintResolver senders = new SenderConstraintResolver(dpop, events::add, ISSUER + "/token", deployment);
        return new ClientCredentialsService(clients, secrets, keys, assertions, claimSource, signer, ids,
                Clock.fixed(NOW, ZoneOffset.UTC), ISSUER, TTL, senders, profiles);
    }

    private TokenResult issue(String clientId, String secret, String scope, List<String> resources) {
        return issue(TENANT_A, clientId, secret, scope, resources, null, PERMISSIVE);
    }

    private TokenResult issue(RealmKey realm, String clientId, String secret, String scope, List<String> resources,
            String cert, SenderBinding.Deployment deployment) {
        return service(deployment)
                .issue(new ClientCredentialsCommand(realm, clientId, secret, scope, resources, cert))
                .await().indefinitely();
    }

    private TokenResult issueBound(String clientId, String cert, String proof, SenderBinding.Deployment deployment) {
        return service(deployment)
                .issue(new ClientCredentialsCommand(TENANT_A, clientId, SECRET, ClientSecretPresentation.POST, null, null,
                        List.of(), cert, proof))
                .await().indefinitely();
    }

    private static void assertFailed(TokenResult result, AuthorizationError error) {
        assertThat(result).isInstanceOfSatisfying(TokenResult.Failed.class,
                failed -> assertThat(failed.error()).isEqualTo(error));
    }

    @Test
    @DisplayName("a registered client gets a token for itself: sub = client_id, its scopes, audience, roles, tenant")
    void issuesATokenForTheClient() {
        TokenResult result = issue("service", SECRET, null, List.of());

        assertThat(result).isInstanceOfSatisfying(TokenResult.Issued.class, issued -> {
            assertThat(issued.tokenType()).isEqualTo("Bearer");
            assertThat(issued.expiresInSecs()).isEqualTo(TTL.toSeconds());
            assertThat(issued.scope()).isEqualTo("orders.read orders.write");
            assertThat(issued.refreshToken()).isNull();
            assertThat(issued.idToken()).isNull();
        });
        Map<String, Object> claims = signed.get().claims();
        assertThat(claims)
                .containsEntry("iss", ISSUER)
                .containsEntry("sub", "service")
                .containsEntry("client_id", "service")
                .containsEntry("scope", "orders.read orders.write")
                .containsEntry("roles", List.of("ops", "reader"))
                .containsEntry("realm_tenant", TENANT_A.tenant().value().toString())
                .containsEntry("realm_baseline", TENANT_A.baseline().value().toString())
                .containsEntry("iat", NOW.getEpochSecond())
                .containsEntry("exp", NOW.plus(TTL).getEpochSecond())
                // Its one registered audience, as a single string (RFC 9068 §2.2, RFC 7519 §4.1.3).
                .containsEntry("aud", ORDERS)
                .doesNotContainKey("cnf");
    }

    @Test
    @DisplayName("requested scopes narrow the grant; a scope outside the registration is invalid_scope")
    void scopesNarrowButNeverWiden() {
        assertThat(issue("service", SECRET, "orders.read", List.of()))
                .isInstanceOfSatisfying(TokenResult.Issued.class, i -> assertThat(i.scope()).isEqualTo("orders.read"));
        assertFailed(issue("service", SECRET, "orders.read admin", List.of()), AuthorizationError.INVALID_SCOPE);
    }

    @Test
    @DisplayName("a registered scope outside the realm's catalogue is invalid_scope, and so is a default outside it")
    void realmCatalogueBoundsTheGrant() {
        profiles = StandardProfiles.checkWith(ScopeCatalogue.declared(List.of("openid", "orders.read")));

        assertThat(issue("service", SECRET, "orders.read", List.of()))
                .isInstanceOfSatisfying(TokenResult.Issued.class, i -> assertThat(i.scope()).isEqualTo("orders.read"));
        signed.set(null);
        assertThat(issue("service", SECRET, "orders.write", List.of())).isInstanceOfSatisfying(TokenResult.Failed.class,
                failed -> {
                    assertThat(failed.error()).isEqualTo(AuthorizationError.INVALID_SCOPE);
                    assertThat(failed.description()).contains("not served in this realm");
                });
        // RFC 6749 §3.3: the pre-defined default (all registered scopes) holds orders.write, which the
        // realm does not serve, so the request fails rather than being narrowed silently.
        assertFailed(issue("service", SECRET, null, List.of()), AuthorizationError.INVALID_SCOPE);
        assertThat(signed.get()).as("nothing was signed for a refused scope").isNull();
    }

    @Test
    @DisplayName("the installation's set is the outer bound: effective = instance ∩ tenant ∩ client")
    void installationSetBoundsTheGrant() {
        profiles = StandardProfiles.checkWith(ScopeCatalogue.declared(List.of("openid", "orders.read")),
                ScopeCatalogue.NOT_DECLARED);
        assertThat(issue("service", SECRET, "orders.read", List.of())).isInstanceOf(TokenResult.Issued.class);
        assertFailed(issue("service", SECRET, "orders.write", List.of()), AuthorizationError.INVALID_SCOPE);

        // The realm narrows the installation's set and never widens it.
        profiles = StandardProfiles.checkWith(ScopeCatalogue.declared(List.of("openid", "orders.read")),
                ScopeCatalogue.declared(List.of("openid", "orders.write")));
        assertFailed(issue("service", SECRET, "orders.read", List.of()), AuthorizationError.INVALID_SCOPE);
        assertFailed(issue("service", SECRET, "orders.write", List.of()), AuthorizationError.INVALID_SCOPE);
    }

    @Test
    @DisplayName("a catalogue holding every registered scope leaves the default grant as it was")
    void realmCatalogueHoldingTheRegistration() {
        profiles = StandardProfiles.checkWith(ScopeCatalogue.declared(List.of("openid", "orders.read", "orders.write")));

        assertThat(issue("service", SECRET, null, List.of())).isInstanceOfSatisfying(TokenResult.Issued.class,
                i -> assertThat(i.scope()).isEqualTo("orders.read orders.write"));
    }

    @Test
    @DisplayName("A1: a client with one audience may name it; any other resource, or the issuer, is invalid_target")
    void singleAudienceClientMayNameIt() {
        assertThat(issue("service", SECRET, null, List.of(ORDERS))).isInstanceOf(TokenResult.Issued.class);
        assertThat(signed.get().claims()).containsEntry("aud", ORDERS);

        signed.set(null);
        assertFailed(issue("service", SECRET, null, List.of("https://other.example")), AuthorizationError.INVALID_TARGET);
        assertFailed(issue("service", SECRET, null, List.of(ISSUER)), AuthorizationError.INVALID_TARGET);
        assertThat(signed.get()).as("nothing was signed for a refused resource").isNull();
    }

    @Test
    @DisplayName("A1: a client with several audiences and no resource is invalid_target, and nothing is signed")
    void severalAudiencesNeedAResource() {
        TokenResult result = issue("multi-audience", SECRET, null, List.of());

        assertThat(result).isInstanceOfSatisfying(TokenResult.Failed.class, failed -> {
            assertThat(failed.error()).isEqualTo(AuthorizationError.INVALID_TARGET);
            assertThat(failed.description()).contains("name one with the resource parameter");
        });
        assertThat(signed.get()).as("list order never decides the audience").isNull();
    }

    @Test
    @DisplayName("A1: a client with several audiences that names one gets a token for that one alone")
    void severalAudiencesNamingOne() {
        assertThat(issue("multi-audience", SECRET, null, List.of(BILLING))).isInstanceOf(TokenResult.Issued.class);
        assertThat(signed.get().claims()).containsEntry("aud", BILLING);

        assertThat(issue("multi-audience", SECRET, null, List.of(ORDERS))).isInstanceOf(TokenResult.Issued.class);
        assertThat(signed.get().claims()).containsEntry("aud", ORDERS);
    }

    @Test
    @DisplayName("A1: two or more resources are invalid_target, even when each is registered")
    void moreThanOneResourceIsRefused() {
        TokenResult result = issue("multi-audience", SECRET, null, List.of(ORDERS, BILLING));

        assertThat(result).isInstanceOfSatisfying(TokenResult.Failed.class, failed -> {
            assertThat(failed.error()).isEqualTo(AuthorizationError.INVALID_TARGET);
            assertThat(failed.description()).contains("at most one resource");
        });
        assertFailed(issue("multi-audience", SECRET, null, List.of(ORDERS, "https://other.example")),
                AuthorizationError.INVALID_TARGET);
        assertFailed(issue("service", SECRET, null, List.of(ORDERS, ORDERS)), AuthorizationError.INVALID_TARGET);
        assertThat(signed.get()).as("nothing was signed").isNull();
    }

    @Test
    @DisplayName("A1: with several audiences, an unregistered resource or the issuer is still invalid_target")
    void severalAudiencesNeverWiden() {
        assertFailed(issue("multi-audience", SECRET, null, List.of("https://other.example")),
                AuthorizationError.INVALID_TARGET);
        assertFailed(issue("multi-audience", SECRET, null, List.of(ISSUER)), AuthorizationError.INVALID_TARGET);
        assertThat(signed.get()).isNull();
    }

    @Test
    @DisplayName("a client with no registered audience is refused: aud is never the issuer")
    void clientWithoutAudienceIsRefused() {
        assertFailed(issue("no-audience", SECRET, null, List.of()), AuthorizationError.UNAUTHORIZED_CLIENT);
    }

    @Test
    @DisplayName("unknown client, wrong or missing secret, and a public client are all invalid_client")
    void clientAuthenticationFailuresLookAlike() {
        assertFailed(issue("nobody", SECRET, null, List.of()), AuthorizationError.INVALID_CLIENT);
        assertFailed(issue("service", "wrong", null, List.of()), AuthorizationError.INVALID_CLIENT);
        assertFailed(issue("service", null, null, List.of()), AuthorizationError.INVALID_CLIENT);
        assertFailed(issue("spa", SECRET, null, List.of()), AuthorizationError.INVALID_CLIENT);
        assertThat(signed.get()).isNull();
    }

    @Test
    @DisplayName("a client not registered for the grant is unauthorized_client")
    void grantMustBeRegistered() {
        assertFailed(issue("code-only", SECRET, null, List.of()), AuthorizationError.UNAUTHORIZED_CLIENT);
    }

    @Test
    @DisplayName("a client of tenant A cannot obtain a token in tenant B; it still can in A")
    void clientIsBoundToItsTenant() {
        assertFailed(issue(TENANT_B, "service", SECRET, null, List.of(), null, PERMISSIVE),
                AuthorizationError.INVALID_CLIENT);
        assertThat(signed.get()).isNull();
        assertThat(issue(TENANT_A, "service", SECRET, null, List.of(), null, PERMISSIVE))
                .isInstanceOf(TokenResult.Issued.class);
    }

    @Test
    @DisplayName("dpop: a valid proof binds cnf.jkt and the token type is DPoP")
    void dpopClientIsBoundToItsProof() {
        TokenResult result = issueBound("dpop-service", null, GOOD_PROOF, PERMISSIVE);

        assertThat(result).isInstanceOfSatisfying(TokenResult.Issued.class,
                issued -> assertThat(issued.tokenType()).isEqualTo("DPoP"));
        assertThat(signed.get().claims()).containsEntry("cnf", Map.of("jkt", JKT));
    }

    @Test
    @DisplayName("dpop: no proof is invalid_dpop_proof, and the mismatch is recorded")
    void dpopClientWithoutProofIsRefused() {
        assertFailed(issueBound("dpop-service", null, null, PERMISSIVE), AuthorizationError.INVALID_DPOP_PROOF);
        assertThat(events).extracting(SenderConstraintEventPort.Event::kind)
                .containsExactly(SenderConstraintEventPort.Kind.BINDING_MISMATCH);
    }

    @Test
    @DisplayName("dpop: an invalid proof is invalid_dpop_proof")
    void dpopClientWithInvalidProofIsRefused() {
        assertFailed(issueBound("dpop-service", null, "forged", PERMISSIVE), AuthorizationError.INVALID_DPOP_PROOF);
    }

    @Test
    @DisplayName("dpop: a believed certificate does not replace the proof")
    void dpopClientCertificateIsNoProof() {
        assertFailed(issueBound("dpop-service", "thumb", null, PERMISSIVE), AuthorizationError.INVALID_DPOP_PROOF);
    }

    @Test
    @DisplayName("mtls: a believed certificate binds cnf.x5t#S256 and the token type stays Bearer")
    void mtlsClientIsBoundToItsCertificate() {
        TokenResult result = issueBound("mtls-service", "thumb", GOOD_PROOF, PERMISSIVE);

        assertThat(result).isInstanceOfSatisfying(TokenResult.Issued.class,
                issued -> assertThat(issued.tokenType()).isEqualTo("Bearer"));
        assertThat(signed.get().claims()).containsEntry("cnf", Map.of("x5t#S256", "thumb"));
    }

    @Test
    @DisplayName("mtls: no certificate is invalid_request")
    void mtlsClientWithoutCertificateIsRefused() {
        assertFailed(issueBound("mtls-service", null, null, PERMISSIVE), AuthorizationError.INVALID_REQUEST);
    }

    @Test
    @DisplayName("mtls: where the certificate is not believed the client is refused, and that is recorded")
    void mtlsClientWhereCertificatesAreNotBelievedIsRefused() {
        assertFailed(issueBound("mtls-service", null, null, new SenderBinding.Deployment(false, true)),
                AuthorizationError.INVALID_CLIENT);
        assertThat(events).extracting(SenderConstraintEventPort.Event::kind)
                .containsExactly(SenderConstraintEventPort.Kind.CERTIFICATE_NOT_BELIEVED);
    }

    @Test
    @DisplayName("none: refused while unbound clients are not allowed")
    void unboundClientIsRefusedWhereNotAllowed() {
        assertFailed(issue(TENANT_A, "service", SECRET, null, List.of(), null, new SenderBinding.Deployment(true, false)),
                AuthorizationError.INVALID_CLIENT);
        assertThat(signed.get()).isNull();
    }

    @Test
    @DisplayName("none: each unbound issuance is counted, with the client, realm and grant")
    void unboundIssuanceIsRecorded() {
        issue("service", SECRET, null, List.of());

        assertThat(events).containsExactly(new SenderConstraintEventPort.Event(
                SenderConstraintEventPort.Kind.UNBOUND_ISSUED, TENANT_A, "service",
                SenderConstraintEventPort.Grant.CLIENT_CREDENTIALS, SenderConstraint.NONE, null));
    }

    @Test
    @DisplayName("an mTLS-authenticated client never authenticates by a secret, so it does not reach the binding")
    void mtlsAuthenticatedClientWithSecretIsRefused() {
        assertFailed(issue("mtls-auth", SECRET, null, List.of()), AuthorizationError.INVALID_CLIENT);
        assertThat(events).isEmpty();
    }

    @Test
    @DisplayName("the secret verifier runs exactly once on every outcome, so a client_id's existence is not timed")
    void verifierRunsOnceOnEveryPath() {
        Map<String, Runnable> paths = new java.util.LinkedHashMap<>();
        paths.put("unknown client", () -> issue("nobody", SECRET, null, List.of()));
        paths.put("other tenant", () -> issue(TENANT_B, "service", SECRET, null, List.of(), null, PERMISSIVE));
        paths.put("public client", () -> issue("spa", SECRET, null, List.of()));
        paths.put("missing secret", () -> issue("service", null, null, List.of()));
        paths.put("wrong secret", () -> issue("service", "wrong", null, List.of()));
        paths.put("not registered for the grant", () -> issue("code-only", SECRET, null, List.of()));
        paths.put("invalid scope", () -> issue("service", SECRET, "admin", List.of()));
        paths.put("success", () -> issue("service", SECRET, null, List.of()));
        paths.forEach((path, request) -> {
            verifierCalls.set(0);
            request.run();
            assertThat(verifierCalls.get()).as(path).isEqualTo(1);
        });
    }

    private TokenResult issueWithAssertion(String clientId, String assertion) {
        return service(PERMISSIVE)
                .issue(new ClientCredentialsCommand(TENANT_A, clientId, null, ClientSecretPresentation.POST, assertion,
                        null, List.of(), null, GOOD_PROOF))
                .await().indefinitely();
    }

    @Test
    @DisplayName("a private_key_jwt client authenticates with an assertion and gets a token for itself")
    void assertionAuthenticatesAKeyedClient() {
        assertThat(issueWithAssertion("keyed", GOOD_ASSERTION)).isInstanceOf(TokenResult.Issued.class);
        assertThat(signed.get().claims()).containsEntry("sub", "keyed").containsEntry("client_id", "keyed");
        assertThat(keyLookups).containsExactly(KEYED);
        assertThat(assertionBudgets).containsExactly(ReplayBudget.TOKEN);
        assertThat(verifierCalls).hasValue(0);
    }

    @Test
    @DisplayName("a workload-identity client authenticates with its issuer's token, never with a secret")
    void workloadIdentityClientUsesTheAssertionPath() {
        assertThat(issueWithAssertion("workload", GOOD_ASSERTION)).isInstanceOf(TokenResult.Issued.class);
        assertThat(keyLookups).containsExactly(WORKLOAD);
        assertThat(assertionChecks).containsExactly(AssertionTrust.ofIssuer("https://platform.example", "sa-1"));
        assertFailed(issue("workload", SECRET, null, List.of()), AuthorizationError.INVALID_CLIENT);
    }

    @Test
    @DisplayName("method mismatch: a secret client's assertion and a keyed client's secret are invalid_client")
    void eachClientAuthenticatesOnlyWithItsMethod() {
        assertFailed(issueWithAssertion("service", GOOD_ASSERTION), AuthorizationError.INVALID_CLIENT);
        assertFailed(issue("keyed", SECRET, null, List.of()), AuthorizationError.INVALID_CLIENT);
        assertThat(signed.get()).isNull();
    }

    @Test
    @DisplayName("the key source and the assertion verifier run once on every outcome, with no trust unless keyed")
    void assertionPathRunsTheSameStepsOnEveryOutcome() {
        Map<String, String> clientsAndAssertions = new java.util.LinkedHashMap<>();
        clientsAndAssertions.put("nobody", GOOD_ASSERTION);
        clientsAndAssertions.put("spa", GOOD_ASSERTION);
        clientsAndAssertions.put("service", GOOD_ASSERTION);
        clientsAndAssertions.put("keyed", "a-bad-assertion");
        clientsAndAssertions.forEach((client, assertion) -> {
            keyLookups.clear();
            assertionChecks.clear();
            assertFailed(issueWithAssertion(client, assertion), AuthorizationError.INVALID_CLIENT);
            assertThat(keyLookups).as(client).hasSize(1);
            assertThat(assertionChecks).as(client).hasSize(1);
            assertThat(assertionChecks.get(0) == null).as(client).isEqualTo(!"keyed".equals(client));
        });
        assertThat(keyLookups.get(0)).isEqualTo(KEYED);
    }

    @Test
    @DisplayName("realm claims from the claim pipeline are overwritten by the request's realm")
    void realmClaimsCannotBeSetUpstream() {
        // A claim source answering for another realm, with profile granted, makes the contributor
        // write that realm's realm_tenant; the mint path must overwrite it.
        ClaimSourcePort foreign = (subject, realm, scopes) ->
                Uni.createFrom().item(new ClaimContext(new Subject(subject.subjectId(), TENANT_B), TENANT_B,
                        List.of(), scopes));
        TokenResult result = service(PERMISSIVE, foreign)
                .issue(new ClientCredentialsCommand(TENANT_A, "profile-service", SECRET, "profile", List.of(), null))
                .await().indefinitely();

        assertThat(result).isInstanceOf(TokenResult.Issued.class);
        assertThat(signed.get().claims())
                .containsEntry("realm_tenant", TENANT_A.tenant().value().toString())
                .containsEntry("realm_baseline", TENANT_A.baseline().value().toString());
    }
}
