// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.adapter.rest.support.DpopTestClient;
import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeClientSecretVerifier;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;
import io.restassured.config.RedirectConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A confidential client's registered mode decides its binding on the authorization-code and
 * {@code client_credentials} grants (ADR-IAM-009 D1), under the test profile's defaults: the
 * certificate header is believed and unbound clients are not allowed.
 */
@QuarkusTest
@DisplayName("Confidential clients — the registered mode binds the code and client_credentials grants")
class ConfidentialSenderConstraintFlowTest {

    private static final String TOKEN_ENDPOINT = "https://issuer.test.example/token";
    private static final String REDIRECT_URI = FakeClientRepository.REDIRECT_URI;
    private static final String DPOP_CLIENT = FakeClientRepository.CONFIDENTIAL_DPOP_CLIENT_ID;
    private static final String MTLS_CLIENT = FakeClientRepository.CONFIDENTIAL_CLIENT_ID;
    private static final String UNBOUND_CLIENT = FakeClientRepository.CONFIDENTIAL_UNBOUND_CLIENT_ID;
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();

    private final DpopTestClient dpop = new DpopTestClient();
    private final String tenant = UUID.randomUUID().toString();

    @Test
    @DisplayName("code grant, dpop: a proof binds cnf.jkt and the token type is DPoP")
    void codeGrant_dpopClient_isBoundToItsProof() {
        Response token = codeGrant(DPOP_CLIENT).header("DPoP", dpop.proof(TOKEN_ENDPOINT)).when().post("/token");

        token.then().statusCode(200).body("token_type", Matchers.equalTo("DPoP"));
        assertThat(cnfOf(token)).containsExactly(Map.entry("jkt", dpop.jkt()));
    }

    @Test
    @DisplayName("code grant, dpop: no proof is invalid_dpop_proof with a DPoP challenge")
    void codeGrant_dpopClient_withoutProof_isRefused() {
        codeGrant(DPOP_CLIENT).when().post("/token").then()
                .statusCode(400)
                .body("error", Matchers.equalTo("invalid_dpop_proof"))
                .header("WWW-Authenticate", Matchers.containsString("DPoP"));
    }

    @Test
    @DisplayName("code grant, dpop: a believed certificate does not replace the proof")
    void codeGrant_dpopClient_certificateIsNoProof() {
        codeGrant(DPOP_CLIENT).header("X-Client-Certificate", TestClientCertificate.PEM).when().post("/token").then()
                .statusCode(400)
                .body("error", Matchers.equalTo("invalid_dpop_proof"));
    }

    @Test
    @DisplayName("code grant, mtls: a presented proof is ignored and the certificate binds")
    void codeGrant_mtlsClient_ignoresTheProof() {
        Response token = codeGrant(MTLS_CLIENT)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .header("DPoP", dpop.proof(TOKEN_ENDPOINT))
                .when().post("/token");

        token.then().statusCode(200).body("token_type", Matchers.equalTo("Bearer"));
        assertThat(cnfOf(token)).containsExactly(Map.entry("x5t#S256", TestClientCertificate.X5T_S256));
    }

    @Test
    @DisplayName("code grant, none: refused while unbound clients are not allowed")
    void codeGrant_unboundClient_isRefused() {
        codeGrant(UNBOUND_CLIENT).when().post("/token").then()
                .statusCode(401)
                .body("error", Matchers.equalTo("invalid_client"));
    }

    @Test
    @DisplayName("client_credentials, dpop: a proof binds cnf.jkt and the token type is DPoP")
    void clientCredentials_dpopClient_isBoundToItsProof() {
        Response token = clientCredentials(DPOP_CLIENT).header("DPoP", dpop.proof(TOKEN_ENDPOINT)).when().post("/token");

        token.then().statusCode(200).body("token_type", Matchers.equalTo("DPoP"));
        assertThat(cnfOf(token)).containsExactly(Map.entry("jkt", dpop.jkt()));
    }

    @Test
    @DisplayName("client_credentials, dpop: no proof is invalid_dpop_proof")
    void clientCredentials_dpopClient_withoutProof_isRefused() {
        clientCredentials(DPOP_CLIENT).when().post("/token").then()
                .statusCode(400)
                .body("error", Matchers.equalTo("invalid_dpop_proof"));
    }

    @Test
    @DisplayName("client_credentials, dpop: a proof for another endpoint is invalid_dpop_proof")
    void clientCredentials_dpopClient_proofForAnotherEndpoint_isRefused() {
        clientCredentials(DPOP_CLIENT).header("DPoP", dpop.proof("https://other.example/token"))
                .when().post("/token").then()
                .statusCode(400)
                .body("error", Matchers.equalTo("invalid_dpop_proof"));
    }

    @Test
    @DisplayName("client_credentials, none: refused while unbound clients are not allowed")
    void clientCredentials_unboundClient_isRefused() {
        clientCredentials(UNBOUND_CLIENT).when().post("/token").then()
                .statusCode(401)
                .body("error", Matchers.equalTo("invalid_client"));
    }

    @Test
    @DisplayName("discovery advertises certificate-bound tokens where the certificate is believed")
    void discovery_advertisesCertificateBoundTokens() {
        given().header("X-Tenant-Id", tenant).when().get("/.well-known/openid-configuration").then()
                .statusCode(200)
                .body("tls_client_certificate_bound_access_tokens", Matchers.equalTo(true))
                .body("dpop_signing_alg_values_supported", Matchers.hasItem("ES256"));
    }

    // ----------------------------------------------------------------- helpers

    private RequestSpecification codeGrant(String clientId) {
        String verifier = newVerifier();
        String code = authorize(clientId, verifier);
        return given().config(noFollow())
                .header("X-Tenant-Id", tenant)
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "authorization_code")
                .formParam("code", code)
                .formParam("redirect_uri", REDIRECT_URI)
                .formParam("client_id", clientId)
                .formParam("code_verifier", verifier)
                .formParam("client_secret", FakeClientSecretVerifier.CORRECT_SECRET);
    }

    private RequestSpecification clientCredentials(String clientId) {
        return given()
                .header("X-Tenant-Id", tenant)
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", clientId)
                .formParam("client_secret", FakeClientSecretVerifier.CORRECT_SECRET);
    }

    private String authorize(String clientId, String verifier) {
        Response authorize = given().config(noFollow())
                .header("X-Tenant-Id", tenant)
                .header("X-Subject-Id", "user-sub-1")
                .queryParam("response_type", "code")
                .queryParam("client_id", clientId)
                .queryParam("redirect_uri", REDIRECT_URI)
                .queryParam("scope", "openid")
                .queryParam("state", "state-c")
                .queryParam("nonce", "nonce-c")
                .queryParam("code_challenge", s256(verifier))
                .queryParam("code_challenge_method", "S256")
                .when().get("/authorize");
        authorize.then().statusCode(302);
        String code = queryOf(authorize.getHeader("Location")).get("code");
        assertThat(code).isNotBlank();
        return code;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cnfOf(Response token) {
        String payload = token.jsonPath().getString("access_token").split("\\.")[1];
        String json = new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8);
        return (Map<String, Object>) io.restassured.path.json.JsonPath.from(json).getMap("$").get("cnf");
    }

    private static RestAssuredConfig noFollow() {
        return RestAssured.config().redirect(RedirectConfig.redirectConfig().followRedirects(false));
    }

    private static Map<String, String> queryOf(String location) {
        assertThat(location).isNotBlank();
        Map<String, String> out = new LinkedHashMap<>();
        for (String pair : URI.create(location).getQuery().split("&")) {
            int eq = pair.indexOf('=');
            out.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return out;
    }

    private static String newVerifier() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        return B64URL.encodeToString(bytes);
    }

    private static String s256(String verifier) {
        try {
            return B64URL.encodeToString(MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
