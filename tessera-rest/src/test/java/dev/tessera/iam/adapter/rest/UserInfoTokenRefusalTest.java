package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;

import dev.tessera.iam.adapter.rest.support.DpopTestClient;
import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeClientSecretVerifier;
import dev.tessera.iam.adapter.rest.support.FakeTenantRegistry;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Access tokens the UserInfo endpoint refuses: not valid, expired, for another resource, for
 * another realm, revoked, presented without the proof their binding requires, or not issued for a
 * person. Each is {@code 401} with {@code WWW-Authenticate} naming {@code invalid_token} or
 * {@code invalid_dpop_proof} (RFC 6750 §3.1, RFC 9449 §7.1), or {@code 403 insufficient_scope},
 * and none carries a body.
 */
@QuarkusTest
@DisplayName("/userinfo — invalid, expired, revoked, misbound and foreign tokens are refused")
class UserInfoTokenRefusalTest extends UserInfoSupport {

    @Inject
    FakeTenantRegistry registry;

    @AfterEach
    void restoreRealm() {
        registry.restore(TenantId.fromString(TENANT));
    }

    // ------------------------------------------------------------------ invalid_token

    @Test
    @DisplayName("a token that is not a token: 401 Bearer invalid_token")
    void garbageToken_isInvalid() {
        assertInvalidToken(inRealm().header("Authorization", "Bearer not-a-jwt").when().get("/userinfo"), "Bearer");
    }

    @Test
    @DisplayName("control: an unexpired realm-signed bearer token for /userinfo is answered")
    void forgedControl_isAnswered() {
        long now = Instant.now().getEpochSecond();
        inRealm().header("Authorization", "Bearer " + signed(now, now + 300))
                .when().get("/userinfo")
                .then().statusCode(200)
                .body("sub", Matchers.equalTo(SUBJECT));
    }

    @Test
    @DisplayName("the same token once expired: 401 Bearer invalid_token")
    void expiredToken_isInvalid() {
        long now = Instant.now().getEpochSecond();
        assertInvalidToken(inRealm().header("Authorization", "Bearer " + signed(now - 600, now - 300))
                .when().get("/userinfo"), "Bearer");
    }

    @Test
    @DisplayName("a token for another resource: 401 invalid_token, its claims are not released")
    void wrongAudience_isInvalid() {
        // public-spa's person tokens are for the client's own API, not for /userinfo.
        String token = dpopToken(FakeClientRepository.PUBLIC_CLIENT_ID, "openid email profile");

        assertInvalidToken(dpopGet(token), "DPoP");
    }

    @Test
    @DisplayName("a token of one realm presented in another never reads its user: 401 invalid_token")
    void otherRealm_isInvalid() {
        String token = dpopToken(SPA, "openid email profile");

        assertInvalidToken(given().config(noFollow())
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .header("Authorization", "DPoP " + token)
                .header("DPoP", dpop.resourceProof("GET", USERINFO, token))
                .when().get("/userinfo"), "DPoP");
    }

    @Test
    @DisplayName("a token issued before the client's grants were revoked: 401 invalid_token")
    void revokedGrants_isInvalid() {
        String token = dpopToken(FakeClientRepository.USERINFO_MUTABLE_CLIENT_ID, "openid email");
        dpopGet(token).then().statusCode(200);

        FakeClientRepository.revokeMutableClientGrants(Instant.now().plusSeconds(60));

        assertInvalidToken(dpopGet(token), "DPoP");
    }

    @Test
    @DisplayName("a token of a suspended tenant: 401 invalid_token")
    void suspendedTenant_isInvalid() {
        String token = dpopToken(SPA, "openid email");
        registry.suspend(TenantId.fromString(TENANT));

        assertInvalidToken(dpopGet(token), "DPoP");
    }

    @Test
    @DisplayName("an unreadable tenant registry: 503, never an answer")
    void unreadableRegistry_isUnavailable() {
        String token = dpopToken(SPA, "openid email");
        registry.failReadsOf(TenantId.fromString(TENANT));

        dpopGet(token).then().statusCode(503)
                .body(Matchers.not(Matchers.containsString("ada@example.com")));
    }

    @Test
    @DisplayName("a certificate-bound token without its certificate: 401 Bearer invalid_token")
    void certificateBoundWithoutCertificate_isInvalid() {
        assertInvalidToken(inRealm().header("Authorization", "Bearer " + certificateBoundToken("openid email"))
                .when().get("/userinfo"), "Bearer");
    }

    // ------------------------------------------------------------------ DPoP binding

    @Test
    @DisplayName("a DPoP-bound token under the Bearer scheme: 401 with a DPoP invalid_token challenge")
    void dpopBoundAsBearer_isInvalid() {
        String token = dpopToken(SPA, "openid email");

        assertInvalidToken(inRealm().header("Authorization", "Bearer " + token)
                .header("DPoP", dpop.resourceProof("GET", USERINFO, token))
                .when().get("/userinfo"), "DPoP");
    }

    @Test
    @DisplayName("a DPoP-bound token in a form body: 401 with a DPoP invalid_token challenge")
    void dpopBoundInFormBody_isInvalid() {
        String token = dpopToken(SPA, "openid email");

        assertInvalidToken(inRealm().header("DPoP", dpop.resourceProof("POST", USERINFO, token))
                .contentType("application/x-www-form-urlencoded")
                .formParam("access_token", token)
                .when().post("/userinfo"), "DPoP");
    }

    @Test
    @DisplayName("an unbound token under the DPoP scheme: 401 invalid_token")
    void unboundAsDpop_isInvalid() {
        long now = Instant.now().getEpochSecond();
        String token = signed(now, now + 300);

        assertInvalidToken(inRealm().header("Authorization", "DPoP " + token)
                .header("DPoP", dpop.resourceProof("GET", USERINFO, token))
                .when().get("/userinfo"), "DPoP");
    }

    @Test
    @DisplayName("a DPoP-bound token with no proof: 401 invalid_dpop_proof")
    void noProof_isInvalidProof() {
        assertInvalidProof(inRealm().header("Authorization", "DPoP " + dpopToken(SPA, "openid"))
                .when().get("/userinfo"));
    }

    @Test
    @DisplayName("a proof without ath, or with the ath of another token: 401 invalid_dpop_proof")
    void proofNotBoundToTheToken_isInvalidProof() {
        String token = dpopToken(SPA, "openid");
        String other = dpopToken(SPA, "openid email");

        assertInvalidProof(withProof(token, dpop.resourceProof("GET", USERINFO, null)));
        assertInvalidProof(withProof(token, dpop.resourceProof("GET", USERINFO, other)));
    }

    @Test
    @DisplayName("a proof for another method or another URL: 401 invalid_dpop_proof")
    void proofForAnotherRequest_isInvalidProof() {
        String token = dpopToken(SPA, "openid");

        assertInvalidProof(withProof(token, dpop.resourceProof("POST", USERINFO, token)));
        assertInvalidProof(withProof(token, dpop.resourceProof("GET", TOKEN_ENDPOINT, token)));
    }

    @Test
    @DisplayName("a proof presented twice: the replay is 401 invalid_dpop_proof")
    void replayedProof_isInvalidProof() {
        String token = dpopToken(SPA, "openid");
        String proof = dpop.resourceProof("GET", USERINFO, token);

        withProof(token, proof).then().statusCode(200);
        assertInvalidProof(withProof(token, proof));
    }

    @Test
    @DisplayName("a valid proof by a key the token is not bound to: 401 invalid_token")
    void proofByAnotherKey_isInvalidToken() {
        String token = dpopToken(SPA, "openid email");

        assertInvalidToken(withProof(token, DpopTestClient.resourceProofByAnotherKey("GET", USERINFO, token)),
                "DPoP");
    }

    // ------------------------------------------------------------------ insufficient_scope

    @Test
    @DisplayName("a client_credentials token has no user: 403 insufficient_scope")
    void clientCredentialsToken_isInsufficientScope() {
        String token = inRealm().header("X-Client-Certificate", TestClientCertificate.PEM)
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", WEB)
                .formParam("client_secret", FakeClientSecretVerifier.CORRECT_SECRET)
                .when().post("/token")
                .then().statusCode(200)
                .extract().jsonPath().getString("access_token");

        bearerGetWithCertificate(token).then().statusCode(403)
                .header("Cache-Control", "no-store")
                .header("WWW-Authenticate", Matchers.allOf(
                        Matchers.startsWith("Bearer error=\"insufficient_scope\""),
                        Matchers.containsString("scope=\"openid\"")))
                .body(Matchers.emptyString());
    }

    // ------------------------------------------------------------------ helpers

    private Response withProof(String token, String proof) {
        return inRealm().header("Authorization", "DPoP " + token).header("DPoP", proof).when().get("/userinfo");
    }

    private static void assertInvalidToken(Response response, String scheme) {
        refused(response, 401).header("WWW-Authenticate",
                Matchers.startsWith(scheme + " error=\"invalid_token\""));
    }

    private static void assertInvalidProof(Response response) {
        refused(response, 401).header("WWW-Authenticate",
                Matchers.allOf(Matchers.startsWith("DPoP error=\"invalid_dpop_proof\""),
                        Matchers.containsString("algs=\"ES256\"")));
    }

    private static ValidatableResponse refused(Response response, int status) {
        return response.then().statusCode(status)
                .header("Cache-Control", "no-store")
                .body(Matchers.emptyString());
    }

    /**
     * An unbound access token for /userinfo signed by the realm's own key, with the given
     * {@code iat} and {@code exp}: unbound so that one bearer header carries it, and hand-built so
     * that it can be already expired.
     */
    private String signed(long issuedAt, long expiresAt) {
        String header = b64("{\"alg\":\"EdDSA\",\"typ\":\"at+jwt\",\"kid\":\"" + keyProvider.keyId(REALM) + "\"}");
        String payload = b64("{\"iss\":\"" + ISSUER + "\",\"sub\":\"" + SUBJECT + "\",\"aud\":\"" + USERINFO
                + "\",\"client_id\":\"" + SPA + "\",\"iat\":" + issuedAt + ",\"exp\":" + expiresAt
                + ",\"jti\":\"" + UUID.randomUUID() + "\",\"scope\":\"openid email\""
                + ",\"realm_tenant\":\"" + REALM.tenant().value() + "\",\"realm_baseline\":\""
                + REALM.baseline().value() + "\"}");
        String signingInput = header + "." + payload;
        return signingInput + "." + B64URL.encodeToString(
                keyProvider.signRaw(REALM, signingInput.getBytes(StandardCharsets.US_ASCII)));
    }

    private static String b64(String json) {
        return B64URL.encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
