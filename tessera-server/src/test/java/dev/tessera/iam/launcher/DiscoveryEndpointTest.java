package dev.tessera.iam.launcher;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;

import io.quarkus.test.junit.QuarkusTest;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Boots the assembly (no datasource needed — discovery reads only configuration) and
 * exercises the OIDC discovery endpoint: the document is generated from the enforced
 * capability set, so it never advertises a capability the server does not enforce, and
 * the issuer is the configured value rather than the request Host.
 */
@QuarkusTest
@DisplayName("OIDC discovery endpoint — generated from the enforced capability set")
class DiscoveryEndpointTest {

    private static final String CONFIGURED_ISSUER = "https://issuer.test.example";

    @Test
    @DisplayName("issuer is the CONFIGURED value, never the request Host header")
    void issuerIsConfiguredNotHost() {
        given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                // A spoofed Host must not influence the advertised issuer.
                .header("Host", "evil.attacker.example")
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                .body("issuer", equalTo(CONFIGURED_ISSUER))
                .body("jwks_uri", equalTo(CONFIGURED_ISSUER + "/jwks"))
                .body("token_endpoint", equalTo(CONFIGURED_ISSUER + "/token"))
                .body("userinfo_endpoint", equalTo(CONFIGURED_ISSUER + "/userinfo"))
                .body("end_session_endpoint", equalTo(CONFIGURED_ISSUER + "/end_session"))
                .body("authorization_endpoint", equalTo(CONFIGURED_ISSUER + "/authorize"));
    }

    @Test
    @DisplayName("discovery never lies: every advertised endpoint is actually served")
    void everyAdvertisedEndpointIsServed() {
        // The invariant, stated as a test rather than as prose: whatever
        // the document advertises under a *_endpoint / *_uri member, the server answers.
        // It once failed when userinfo_endpoint was advertised before it was served; it is
        // served now, and its GET with no token answers 401, so it is probed like the rest.
        //
        // The advertised URLs are issuer-absolute (https://issuer.test.example/...), while
        // the test server is on localhost, so only the PATH is probed.
        //
        // Scope, stated honestly: "not 404" proves a RESOURCE IS MAPPED for the advertised
        // path, not that it serves a correct response. It has to be that weak — /authorize
        // with no query is legitimately a 400, and /jwks answers 500 under %test because
        // there is no datasource behind it. Both still prove something is there to answer.
        // A document advertising a path nothing is mapped to is the specific lie this
        // guards; asserting 200 here would fail on configuration, not on conformance.
        Map<String, ?> document = given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                .extract()
                .jsonPath()
                .getMap("$");

        List<String> advertised = document.entrySet().stream()
                .filter(e -> e.getKey().endsWith("_endpoint") || e.getKey().endsWith("_uri"))
                .filter(e -> e.getValue() instanceof String)
                .map(e -> (String) e.getValue())
                .filter(url -> url.startsWith(CONFIGURED_ISSUER))
                .toList();

        org.assertj.core.api.Assertions.assertThat(advertised)
                .as("discovery advertises at least the token and JWKS endpoints")
                .isNotEmpty();

        for (String url : advertised) {
            String path = url.substring(CONFIGURED_ISSUER.length());
            int status = given()
                    .header("X-Tenant-Id", UUID.randomUUID().toString())
                    .when()
                    .get(path)
                    .then()
                    .extract()
                    .statusCode();

            org.assertj.core.api.Assertions.assertThat(status)
                    .as("discovery advertises %s, so the server must serve it", url)
                    .isNotEqualTo(404);
        }
    }

    @Test
    @DisplayName("a disabled capability never appears; the enforced one does")
    void disabledCapabilitiesNeverAppear() {
        String body = given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                // Code-flow + PKCE S256 are enforced and advertised.
                .body("grant_types_supported", hasItem("authorization_code"))
                .body("grant_types_supported", hasItem("client_credentials"))
                .body("code_challenge_methods_supported", contains("S256"))
                .extract()
                .asString();

        // Insecure capabilities must not appear anywhere in the document.
        org.assertj.core.api.Assertions.assertThat(body)
                .doesNotContain("implicit")
                .doesNotContain("password")
                .doesNotContain("plain")
                .contains("S256")
                .contains("authorization_code");
    }

    @Test
    @DisplayName("revocation and introspection endpoints, their methods, and RFC 9207 iss support are advertised")
    void revocationIntrospectionAndIssAreAdvertised() {
        given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                .body("revocation_endpoint", equalTo(CONFIGURED_ISSUER + "/revoke"))
                .body("introspection_endpoint", equalTo(CONFIGURED_ISSUER + "/introspect"))
                .body("authorization_response_iss_parameter_supported", equalTo(true))
                .body("revocation_endpoint_auth_methods_supported",
                        contains("client_secret_basic", "client_secret_post", "private_key_jwt", "none"))
                .body("introspection_endpoint_auth_methods_supported",
                        contains("client_secret_basic", "client_secret_post", "private_key_jwt"))
                .body("revocation_endpoint_auth_signing_alg_values_supported", contains("ES256", "PS256", "RS256"))
                .body("introspection_endpoint_auth_signing_alg_values_supported", contains("ES256", "PS256", "RS256"));
    }

    @Test
    @DisplayName("the token endpoint lists exactly the verified methods: the secret ones, private_key_jwt and none")
    void tokenEndpointMethodsAreTheVerifiedOnes() {
        given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                .body("token_endpoint_auth_methods_supported",
                        contains("client_secret_basic", "client_secret_post", "private_key_jwt", "none"))
                .body("token_endpoint_auth_methods_supported", not(hasItem("tls_client_auth")))
                .body("scopes_supported", contains("openid", "profile", "email"))
                .body("claims_supported", hasItem("email"))
                .body("claims_supported", hasItem("name"));
    }

    @Test
    @DisplayName("the advertised revocation and introspection endpoints answer a POST (401 without a client), not 404")
    void revocationAndIntrospectionAreServed() {
        for (String path : List.of("/revoke", "/introspect")) {
            given()
                    .header("X-Tenant-Id", UUID.randomUUID().toString())
                    .contentType("application/x-www-form-urlencoded")
                    .formParam("token", "anything")
                    .when()
                    .post(path)
                    .then()
                    .statusCode(401)
                    .body("error", equalTo("invalid_client"));
        }
    }

    @Test
    @DisplayName("no symmetric HS* signing algorithm is ever advertised")
    void noSymmetricSigningAlg() {
        given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                .body("id_token_signing_alg_values_supported", contains("EdDSA", "ES256"))
                .body("id_token_signing_alg_values_supported", not(hasItem(containsString("HS"))));
    }

    @Test
    @DisplayName("the discovery response carries a Cache-Control max-age")
    void cacheControlHeaderPresent() {
        given()
                .header("X-Tenant-Id", UUID.randomUUID().toString())
                .when()
                .get("/.well-known/openid-configuration")
                .then()
                .statusCode(200)
                .header("Cache-Control", containsString("max-age="));
    }
}
