// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.adapter.rest.support.DpopTestClient;
import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeClientSecretVerifier;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The certificate header under the production default, where it is not believed: a spoofed
 * certificate binds nothing, a client registered {@code mtls} is refused (ADR-IAM-009 D1
 * consequence 2), and discovery does not advertise certificate-bound tokens.
 */
@QuarkusTest
@TestProfile(ClientCertificateTrustBoundaryTest.ProductionDefault.class)
@DisplayName("X-Client-Certificate under the production default — a spoofed certificate binds nothing")
class ClientCertificateTrustBoundaryTest {

    public static class ProductionDefault implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("iam.client-certificate.trust-header", "false");
        }
    }

    @Test
    @DisplayName("an mtls client that sends the header is refused: its certificate is not believed")
    void mtlsClientIsRefusedWhereTheCertificateIsNotBelieved() {
        given()
                .header("X-Tenant-Id", FakeClientRepository.MACHINE_TENANT)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .auth().preemptive().basic(FakeClientRepository.MACHINE_CLIENT_ID, FakeClientSecretVerifier.CORRECT_SECRET)
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .when().post("/token")
                .then().statusCode(401)
                .body("error", Matchers.equalTo("invalid_client"))
                .body("access_token", Matchers.nullValue());
    }

    @Test
    @DisplayName("a dpop client that also sends the header is bound to its proof, never to the certificate")
    void dpopClientIsBoundToItsProofOnly() {
        DpopTestClient dpop = new DpopTestClient();
        Response response = given()
                .header("X-Tenant-Id", FakeClientRepository.MACHINE_TENANT)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .header("DPoP", dpop.proof("https://issuer.test.example/token"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", FakeClientRepository.CONFIDENTIAL_DPOP_CLIENT_ID)
                .formParam("client_secret", FakeClientSecretVerifier.CORRECT_SECRET)
                .when().post("/token");
        response.then().statusCode(200);
        String payload = response.jsonPath().getString("access_token").split("\\.")[1];
        assertThat(new String(Base64.getUrlDecoder().decode(payload), StandardCharsets.UTF_8))
                .contains("\"jkt\"")
                .doesNotContain("x5t#S256");
    }

    @Test
    @DisplayName("discovery does not advertise certificate-bound tokens")
    void discoveryDoesNotAdvertiseCertificateBoundTokens() {
        given().header("X-Tenant-Id", FakeClientRepository.MACHINE_TENANT)
                .when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("tls_client_certificate_bound_access_tokens", Matchers.equalTo(false));
    }
}
