package dev.tessera.iam.adapter.rest;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeTenantRegistry;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The UserInfo endpoint (OpenID Connect Core 1.0 §5.3) answering an accepted access token: how the
 * token is presented, which claims are released, and what a request without a usable token gets.
 * The refusals of a presented token are in {@link UserInfoTokenRefusalTest}.
 */
@QuarkusTest
@DisplayName("GET and POST /userinfo — sub and the claims of the granted scopes")
class UserInfoFlowTest extends UserInfoSupport {

    @Inject
    FakeTenantRegistry registry;

    @AfterEach
    void restoreRealm() {
        registry.restore(TenantId.fromString(TENANT));
    }

    @Test
    @DisplayName("GET with a DPoP-bound token: sub, email, email_verified and name, as no-store JSON")
    void dpopGet_returnsSubAndGrantedClaims() {
        Response response = dpopGet(dpopToken(SPA, "openid email profile"));

        response.then().statusCode(200)
                .contentType("application/json")
                .header("Cache-Control", "no-store")
                .header("Pragma", "no-cache");
        assertThat(response.jsonPath().getMap("$")).containsExactlyInAnyOrderEntriesOf(Map.of(
                "sub", SUBJECT, "email", "ada@example.com", "email_verified", true, "name", "Ada Lovelace"));
    }

    @Test
    @DisplayName("POST with the token in the Authorization header answers as GET does")
    void dpopPost_returnsClaims() {
        String token = dpopToken(SPA, "openid email profile");

        inRealm().header("Authorization", "DPoP " + token)
                .header("DPoP", dpop.resourceProof("POST", USERINFO, token))
                .when().post("/userinfo")
                .then().statusCode(200)
                .header("Cache-Control", "no-store")
                .body("sub", Matchers.equalTo(SUBJECT))
                .body("email", Matchers.equalTo("ada@example.com"));
    }

    @Test
    @DisplayName("only the granted scopes release claims: openid alone is sub alone")
    void onlyGrantedScopes_releaseClaims() {
        assertThat(dpopGet(dpopToken(SPA, "openid email")).jsonPath().getMap("$"))
                .containsEntry("email", "ada@example.com").doesNotContainKey("name");
        assertThat(dpopGet(dpopToken(SPA, "openid")).jsonPath().getMap("$"))
                .containsExactly(Map.entry("sub", SUBJECT));
    }

    @Test
    @DisplayName("a certificate-bound token as a Bearer header, over its certificate, is answered")
    void certificateBoundBearer_returnsClaims() {
        bearerGetWithCertificate(certificateBoundToken("openid profile"))
                .then().statusCode(200)
                .body("sub", Matchers.equalTo(SUBJECT))
                .body("name", Matchers.equalTo("Ada Lovelace"))
                .body("email", Matchers.nullValue());
    }

    @Test
    @DisplayName("a bearer token in a form-encoded POST body is accepted (RFC 6750 §2.2)")
    void bearerTokenInFormBody_returnsClaims() {
        inRealm().header("X-Client-Certificate", TestClientCertificate.PEM)
                .contentType("application/x-www-form-urlencoded")
                .formParam("access_token", certificateBoundToken("openid email"))
                .when().post("/userinfo")
                .then().statusCode(200)
                .header("Cache-Control", "no-store")
                .body("sub", Matchers.equalTo(SUBJECT))
                .body("email", Matchers.equalTo("ada@example.com"));
    }

    @Test
    @DisplayName("a scope the realm stops offering after issuance releases nothing at the next call")
    void realmNarrowedAfterIssuance_dropsItsClaims() {
        String token = dpopToken(SPA, "openid email profile");
        assertThat(dpopGet(token).jsonPath().getMap("$")).containsKeys("email", "email_verified", "name");

        // The declaration narrows the realm's scope set: email is no longer offered.
        registry.declareScopes(TenantId.fromString(TENANT), ScopeCatalogue.declared(List.of("openid", "profile")));

        Response narrowed = dpopGet(token);
        narrowed.then().statusCode(200);
        assertThat(narrowed.jsonPath().getMap("$"))
                .containsEntry("sub", SUBJECT)
                .containsEntry("name", "Ada Lovelace")
                .doesNotContainKeys("email", "email_verified");
    }

    @Test
    @DisplayName("a scope the client stops registering after issuance releases nothing at the next call")
    void clientNarrowedAfterIssuance_dropsItsClaims() {
        String token = dpopToken(FakeClientRepository.USERINFO_MUTABLE_CLIENT_ID, "openid email profile");

        FakeClientRepository.narrowMutableClientScopes(Set.of("email"));

        assertThat(dpopGet(token).jsonPath().getMap("$"))
                .containsEntry("email", "ada@example.com")
                .doesNotContainKey("name");
    }

    @Test
    @DisplayName("no token: 401 with Bearer and DPoP challenges and no error code (RFC 6750 §3.1)")
    void noToken_isChallengedWithoutAnErrorCode() {
        Response response = inRealm().when().get("/userinfo");

        response.then().statusCode(401).header("Cache-Control", "no-store");
        assertThat(response.headers().getValues("WWW-Authenticate"))
                .containsExactlyInAnyOrder("Bearer", "DPoP algs=\"ES256\"");
    }

    @Test
    @DisplayName("another Authorization scheme carries no token: 401 with no error code")
    void otherScheme_isNoToken() {
        Response response = inRealm().header("Authorization", "Basic dXNlcjpwYXNz").when().get("/userinfo");

        response.then().statusCode(401);
        assertThat(response.headers().getValues("WWW-Authenticate")).contains("Bearer");
    }

    @Test
    @DisplayName("a token in the query string is never read: 400 invalid_request")
    void queryStringToken_isRefused() {
        String token = certificateBoundToken("openid");

        inRealm().header("X-Client-Certificate", TestClientCertificate.PEM)
                .queryParam("access_token", token)
                .when().get("/userinfo")
                .then().statusCode(400)
                .header("Cache-Control", "no-store")
                .header("WWW-Authenticate", Matchers.startsWith("Bearer error=\"invalid_request\""))
                .body(Matchers.not(Matchers.containsString(SUBJECT)));
    }

    @Test
    @DisplayName("a token in both the header and the body: 400 invalid_request (RFC 6750 §2)")
    void tokenInTwoPlaces_isRefused() {
        String token = certificateBoundToken("openid");

        inRealm().header("X-Client-Certificate", TestClientCertificate.PEM)
                .header("Authorization", "Bearer " + token)
                .contentType("application/x-www-form-urlencoded")
                .formParam("access_token", token)
                .when().post("/userinfo")
                .then().statusCode(400)
                .header("WWW-Authenticate", Matchers.startsWith("Bearer error=\"invalid_request\""));
    }

    @Test
    @DisplayName("discovery advertises userinfo_endpoint at the issuer")
    void discovery_advertisesTheEndpoint() {
        inRealm().when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("userinfo_endpoint", Matchers.equalTo(USERINFO));
    }
}
