package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;

import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeClientSecretVerifier;
import dev.tessera.iam.adapter.rest.support.FakeUserProfiles;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import dev.tessera.iam.domain.authflow.UserProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

/**
 * Shared fixture for the {@code /userinfo} tests: a signed-in person with a profile, and the
 * requests that obtain an access token for the UserInfo endpoint and present it.
 */
abstract class UserInfoSupport extends AuthorizationCodeFlowSupport {

    protected static final String USERINFO = FakeClientRepository.USERINFO;
    protected static final String SPA = FakeClientRepository.USERINFO_SPA_CLIENT_ID;
    protected static final String WEB = FakeClientRepository.USERINFO_WEB_CLIENT_ID;
    protected static final String SUBJECT = "user-sub-userinfo";
    protected static final UserProfile ADA = new UserProfile("ada@example.com", true, "Ada Lovelace");

    @Inject
    FakeUserProfiles profiles;

    @BeforeEach
    void signUp() {
        profiles.set(SUBJECT, ADA);
    }

    @AfterEach
    void forget() {
        profiles.clear(SUBJECT);
        FakeClientRepository.resetMutableClient();
    }

    /** A DPoP-bound access token for {@link #SUBJECT}, issued to the public client {@code clientId}. */
    protected String dpopToken(String clientId, String scope) {
        String verifier = newVerifier();
        Response authorize = authorize(clientId, REDIRECT_URI, scope, "state-u", null, s256(verifier), "S256",
                SUBJECT);
        authorize.then().statusCode(302);
        Response token = tokenWithDpop(clientId, queryOf(authorize.getHeader("Location")).get("code"),
                REDIRECT_URI, verifier, dpop.proof(TOKEN_ENDPOINT));
        token.then().statusCode(200);
        return token.jsonPath().getString("access_token");
    }

    /** A certificate-bound access token for {@link #SUBJECT}, issued to the confidential {@link #WEB}. */
    protected String certificateBoundToken(String scope) {
        String verifier = newVerifier();
        Response authorize = authorize(WEB, REDIRECT_URI, scope, "state-u", null, s256(verifier), "S256", SUBJECT);
        authorize.then().statusCode(302);
        Response token = given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "authorization_code")
                .formParam("code", queryOf(authorize.getHeader("Location")).get("code"))
                .formParam("redirect_uri", REDIRECT_URI)
                .formParam("client_id", WEB)
                .formParam("code_verifier", verifier)
                .formParam("client_secret", FakeClientSecretVerifier.CORRECT_SECRET)
                .when().post("/token");
        token.then().statusCode(200);
        return token.jsonPath().getString("access_token");
    }

    /** A request in this test's realm. */
    protected static RequestSpecification inRealm() {
        return given().config(noFollow()).header("X-Tenant-Id", TENANT);
    }

    /** {@code GET /userinfo} with a DPoP-bound token and a proof for it. */
    protected Response dpopGet(String accessToken) {
        return inRealm()
                .header("Authorization", "DPoP " + accessToken)
                .header("DPoP", dpop.resourceProof("GET", USERINFO, accessToken))
                .when().get("/userinfo");
    }

    /** {@code GET /userinfo} with a certificate-bound token, over the test client certificate. */
    protected static Response bearerGetWithCertificate(String accessToken) {
        return inRealm()
                .header("Authorization", "Bearer " + accessToken)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .when().get("/userinfo");
    }
}
