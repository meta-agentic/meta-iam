package dev.tessera.iam.adapter.rest.refresh;

import dev.tessera.iam.adapter.rest.support.StandardProfiles;
import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.application.RefreshService;
import dev.tessera.iam.application.port.in.RefreshUseCase.RefreshCommand;
import dev.tessera.iam.application.port.in.TokenUseCase.TokenResult;
import dev.tessera.iam.application.port.out.ClientRepositoryPort;
import dev.tessera.iam.application.port.out.ClientSecretVerifierPort;
import dev.tessera.iam.application.port.out.OpaqueIdentifierPort;
import dev.tessera.iam.application.port.out.TokenSignerPort;
import dev.tessera.iam.application.refresh.RefreshTokenCodec;
import dev.tessera.iam.domain.authcode.AuthorizationError;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ClientId;
import dev.tessera.iam.domain.client.ClientSecretPresentation;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.grant.AuthorizationCode;
import dev.tessera.iam.domain.client.grant.GrantType;
import dev.tessera.iam.domain.client.grant.RefreshToken;
import dev.tessera.iam.domain.refresh.FamilyId;
import dev.tessera.iam.domain.refresh.RefreshTokenFamily;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import dev.tessera.iam.domain.token.ClaimSet;
import io.smallrye.mutiny.Uni;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Unit coverage for {@link RefreshService} on the paths the public-client HTTP flow test does not
 * exercise: confidential-client authentication ({@code invalid_client}) and the fail-closed issuance
 * invariant (a tenant mismatch mints nothing — the signer is never called). Uses the real in-memory
 * store with hand-rolled port fakes, mirroring {@code AuthorizationServiceTest}.
 */
@DisplayName("RefreshService — client auth + fail-closed issuance")
class RefreshServiceTest {

    /** The resource the client is registered for and its families were granted (ADR-IAM-009 D3). */
    private static final String API = "https://api.example";

    private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
    private static final RealmKey REALM_A =
            new RealmKey(new TenantId(UUID.randomUUID()), new BaselineId(new UUID(0L, 0L)));
    private static final ClientId CONF_ID = new ClientId(UUID.randomUUID());
    private static final String CONF_WIRE = "conf-web";
    private static final String CORRECT_SECRET = "correct-secret";
    private static final Set<GrantType> CODE_AND_REFRESH =
            Set.of(new AuthorizationCode(), new RefreshToken());

    private final InMemoryRefreshTokenStore store = new InMemoryRefreshTokenStore();
    private final AtomicInteger signerCalls = new AtomicInteger();

    private ClientAuthMethod registeredMethod = ClientAuthMethod.CLIENT_SECRET_POST;
    private Instant grantsValidAfter;

    private final ClientRepositoryPort clients = (realm, clientId) -> Uni.createFrom().item(
            CONF_WIRE.equals(clientId)
                    ? new ConfidentialClient(CONF_ID, realm, CODE_AND_REFRESH,
                            registeredMethod, Set.of("https://c/cb"), Set.of(), Set.of(), List.of(), Set.of(), null,
                            Set.of(), Set.of(API), null,
                            registeredMethod == ClientAuthMethod.MTLS ? SenderConstraint.MTLS : SenderConstraint.DPOP,
                            grantsValidAfter)
                    : (Client) null);

    private final ClientSecretVerifierPort verifier =
            (realm, clientId, secret) -> Uni.createFrom().item(CORRECT_SECRET.equals(secret));

    private final TokenSignerPort signer = new TokenSignerPort() {
        @Override
        public Uni<String> sign(RealmKey realm, String typ, ClaimSet claims) {
            signerCalls.incrementAndGet();
            return Uni.createFrom().item("signed.jwt.value");
        }
    };

    private final OpaqueIdentifierPort ids = new OpaqueIdentifierPort() {
        @Override public String newAuthorizationCode() { return "code"; }
        @Override public String newTokenId() { return "jti"; }
        @Override public String newRefreshToken() { return "new-secret-" + UUID.randomUUID(); }
        @Override public UUID newFamilyId() { return UUID.randomUUID(); }
        @Override public String newSignInSecret() { return UUID.randomUUID().toString(); }
    };

    private RefreshService service() {
        return new RefreshService(clients, verifier, signer, ids, store, store,
                Clock.fixed(T0, ZoneOffset.UTC), "https://issuer.test", Duration.ofMinutes(5), true, StandardProfiles.NO_USER_PROFILES, StandardProfiles.CHECK);
    }

    /** Seeds a live family owned by the confidential client in realm A, returns its wire token. */
    private String seedFamily() {
        FamilyId fid = new FamilyId(UUID.randomUUID());
        String secret = "seed-secret-" + UUID.randomUUID();
        RefreshTokenFamily fam = new RefreshTokenFamily(
                fid, REALM_A, UUID.randomUUID().toString(), CONF_ID,
                RefreshTokenCodec.sha256(secret), null, 0, false, T0, T0.plusSeconds(3600), null, null,
                Set.of(), Set.of(API));
        store.createFamily(fam).await().indefinitely();
        return RefreshTokenCodec.assemble(fid, secret);
    }

    @Test
    @DisplayName("the right secret presented the wrong way, or to an mTLS client, is invalid_client; nothing is issued")
    void registeredMethodIsEnforcedOnRefresh() {
        for (var refused : Map.of(
                ClientAuthMethod.CLIENT_SECRET_BASIC, ClientSecretPresentation.POST,
                ClientAuthMethod.CLIENT_SECRET_POST, ClientSecretPresentation.BASIC,
                ClientAuthMethod.MTLS, ClientSecretPresentation.BASIC).entrySet()) {
            registeredMethod = refused.getKey();
            String wire = seedFamily();
            TokenResult result = service()
                    .redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, refused.getValue(), null))
                    .await().indefinitely();
            assertThat(result).as(refused.getKey().name()).isInstanceOfSatisfying(TokenResult.Failed.class,
                    failed -> assertThat(failed.error()).isEqualTo(AuthorizationError.INVALID_CLIENT));
        }
        assertThat(signerCalls.get()).isZero();

        registeredMethod = ClientAuthMethod.CLIENT_SECRET_BASIC;
        String wire = seedFamily();
        assertThat(service()
                .redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, ClientSecretPresentation.BASIC, null))
                .await().indefinitely()).isInstanceOf(TokenResult.Issued.class);
    }

    private TokenResult refreshSeededFamily() {
        return service()
                .redeem(new RefreshCommand(REALM_A, seedFamily(), CONF_WIRE, CORRECT_SECRET,
                        ClientSecretPresentation.POST, null))
                .await().indefinitely();
    }

    @Test
    @DisplayName("a family created before the client's grants_valid_after is invalid_grant, and nothing is issued")
    void familyBeforeGrantsValidAfterIsInvalidGrant() {
        grantsValidAfter = T0.plusSeconds(1);
        assertThat(refreshSeededFamily()).isInstanceOfSatisfying(TokenResult.Failed.class,
                failed -> assertThat(failed.error()).isEqualTo(AuthorizationError.INVALID_GRANT));
        assertThat(signerCalls.get()).isZero();
    }

    @Test
    @DisplayName("a family created exactly at the client's grants_valid_after is honoured")
    void familyAtGrantsValidAfterIsHonoured() {
        grantsValidAfter = T0;
        assertThat(refreshSeededFamily()).isInstanceOf(TokenResult.Issued.class);
    }

    @Test
    @DisplayName("a family created after the client's grants_valid_after is honoured")
    void familyAfterGrantsValidAfterIsHonoured() {
        grantsValidAfter = T0.minusSeconds(1);
        assertThat(refreshSeededFamily()).isInstanceOf(TokenResult.Issued.class);
    }

    @Test
    @DisplayName("a client with no grants_valid_after refuses no family on that ground")
    void noGrantsValidAfterRefusesNothing() {
        grantsValidAfter = null;
        assertThat(refreshSeededFamily()).isInstanceOf(TokenResult.Issued.class);
    }

    @Test
    @DisplayName("a confidential client presenting a wrong secret is invalid_client; nothing is issued")
    void wrongSecretIsInvalidClient() {
        String wire = seedFamily();
        TokenResult result = service()
                .redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, "WRONG", null))
                .await().indefinitely();
        assertThat(result).isInstanceOf(TokenResult.Failed.class);
        assertThat(((TokenResult.Failed) result).error()).isEqualTo(AuthorizationError.INVALID_CLIENT);
        assertThat(signerCalls).hasValue(0);
    }

    private RealmKey otherRealm() {
        return new RealmKey(new TenantId(UUID.randomUUID()), new BaselineId(new UUID(0L, 0L)));
    }

    private TokenResult redeemAt(RealmKey realm, String wire) {
        return service()
                .redeem(new RefreshCommand(realm, wire, CONF_WIRE, CORRECT_SECRET, null))
                .await().indefinitely();
    }

    @Test
    @DisplayName("a token presented at another realm is invalid_grant")
    void wrongRealmIsInvalidGrant() {
        TokenResult result = redeemAt(otherRealm(), seedFamily());
        assertThat(((TokenResult.Failed) result).error()).isEqualTo(AuthorizationError.INVALID_GRANT);
    }

    @Test
    @DisplayName("a token presented at another realm mints nothing")
    void wrongRealmMintsNothing() {
        redeemAt(otherRealm(), seedFamily());
        assertThat(signerCalls).hasValue(0);
    }

    @Test
    @DisplayName("a wrong-realm presentation does not authenticate the client: a wrong secret there is still invalid_grant")
    void wrongRealmComesBeforeClientAuthentication() {
        TokenResult result = service()
                .redeem(new RefreshCommand(otherRealm(), seedFamily(), CONF_WIRE, "WRONG", null))
                .await().indefinitely();
        assertThat(((TokenResult.Failed) result).error()).isEqualTo(AuthorizationError.INVALID_GRANT);
    }

    @Test
    @DisplayName("after a wrong-realm presentation the token still refreshes at its own realm")
    void tokenStillRefreshesAtItsOwnRealmAfterAWrongRealmPresentation() {
        String wire = seedFamily();
        redeemAt(otherRealm(), wire);
        assertThat(redeemAt(REALM_A, wire)).isInstanceOf(TokenResult.Issued.class);
    }

    @Test
    @DisplayName("a wrong-realm presentation does not burn the family: the next token refreshes too")
    void familyIsNotBurnedByAWrongRealmPresentation() {
        String wire = seedFamily();
        redeemAt(otherRealm(), wire);
        String next = ((TokenResult.Issued) redeemAt(REALM_A, wire)).refreshToken();
        assertThat(redeemAt(REALM_A, next)).isInstanceOf(TokenResult.Issued.class);
    }

    private RefreshService graceService() {
        return new RefreshService(clients, verifier, signer, ids, store, store,
                Clock.fixed(T0, ZoneOffset.UTC), "https://issuer.test", Duration.ofMinutes(5),
                Duration.ofMinutes(5), true, Duration.ofSeconds(30), new byte[32], StandardProfiles.NO_USER_PROFILES, StandardProfiles.CHECK);
    }

    @Test
    @DisplayName("inside the reuse grace, the predecessor at another realm is invalid_grant")
    void graceWrongRealmIsInvalidGrant() {
        String wire = seedFamily();
        RefreshService grace = graceService();
        grace.redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, null)).await().indefinitely();
        TokenResult result = grace
                .redeem(new RefreshCommand(otherRealm(), wire, CONF_WIRE, CORRECT_SECRET, null))
                .await().indefinitely();
        assertThat(((TokenResult.Failed) result).error()).isEqualTo(AuthorizationError.INVALID_GRANT);
    }

    @Test
    @DisplayName("inside the reuse grace, the predecessor still refreshes at its own realm after a wrong-realm try")
    void graceStillWorksAtItsOwnRealm() {
        String wire = seedFamily();
        RefreshService grace = graceService();
        grace.redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, null)).await().indefinitely();
        grace.redeem(new RefreshCommand(otherRealm(), wire, CONF_WIRE, CORRECT_SECRET, null)).await().indefinitely();
        assertThat(grace.redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, null))
                .await().indefinitely()).isInstanceOf(TokenResult.Issued.class);
    }

    @Test
    @DisplayName("the correct secret in the family's own tenant rotates and issues tokens")
    void happyRotate() {
        String wire = seedFamily();
        TokenResult result = service()
                .redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, null))
                .await().indefinitely();
        assertThat(result).isInstanceOf(TokenResult.Issued.class);
        TokenResult.Issued issued = (TokenResult.Issued) result;
        assertThat(issued.accessToken()).isEqualTo("signed.jwt.value");
        assertThat(issued.refreshToken()).isNotBlank().isNotEqualTo(wire);
        assertThat(signerCalls).hasValue(1);
    }

    @Test
    @DisplayName("with the grant disabled, redemption is refused (invalid_grant), signer untouched")
    void disabledRefusesRedemption() {
        String wire = seedFamily();
        RefreshService disabled = new RefreshService(clients, verifier, signer, ids, store, store,
                Clock.fixed(T0, ZoneOffset.UTC), "https://issuer.test", Duration.ofMinutes(5), false, StandardProfiles.NO_USER_PROFILES, StandardProfiles.CHECK);
        TokenResult result = disabled
                .redeem(new RefreshCommand(REALM_A, wire, CONF_WIRE, CORRECT_SECRET, null))
                .await().indefinitely();
        assertThat(result).isInstanceOf(TokenResult.Failed.class);
        assertThat(((TokenResult.Failed) result).error()).isEqualTo(AuthorizationError.INVALID_GRANT);
        assertThat(signerCalls).hasValue(0);
    }

    @Test
    @DisplayName("a malformed / unknown refresh token is invalid_grant")
    void unknownTokenIsInvalidGrant() {
        TokenResult result = service()
                .redeem(new RefreshCommand(REALM_A, "not-a-real-token", CONF_WIRE, CORRECT_SECRET, null))
                .await().indefinitely();
        assertThat(result).isInstanceOf(TokenResult.Failed.class);
        assertThat(((TokenResult.Failed) result).error()).isEqualTo(AuthorizationError.INVALID_GRANT);
        assertThat(signerCalls).hasValue(0);
    }
}
