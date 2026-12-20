// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeClientSecretVerifier;
import dev.tessera.iam.adapter.rest.support.FakeTenantRegistry;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The installation's scope set ({@code iam.oidc.scopes-offered}), the outermost level: a scope it does
 * not offer is {@code invalid_scope} at {@code /token} and {@code /authorize} whatever the realm and
 * the client hold, a realm's catalogue narrows it further (effective = instance ∩ tenant ∩ client),
 * and multi-tenant discovery publishes it.
 */
@QuarkusTest
@TestProfile(InstallationScopesFlowTest.Offering.class)
@DisplayName("The installation's scope set — the outer level, narrowed by the realm, then the client")
class InstallationScopesFlowTest extends AuthorizationCodeFlowSupport {

    private static final String MACHINE_TENANT = FakeClientRepository.MACHINE_TENANT;

    /** The installation offers openid, email and orders.read: not profile, not orders.write. */
    public static class Offering implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("iam.oidc.scopes-offered", "openid,email,orders.read");
        }
    }

    @Inject
    FakeTenantRegistry registry;

    @AfterEach
    void restore() {
        registry.restore(TenantId.fromString(MACHINE_TENANT));
        registry.restore(TenantId.fromString(TENANT));
    }

    private static RequestSpecification machine() {
        return given().config(noFollow())
                .header("X-Tenant-Id", MACHINE_TENANT)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        (FakeClientRepository.MACHINE_CLIENT_ID + ":" + FakeClientSecretVerifier.CORRECT_SECRET)
                                .getBytes(StandardCharsets.UTF_8)))
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials");
    }

    @Test
    @DisplayName("multi-tenant discovery publishes the installation's set")
    void discoveryPublishesTheInstallationSet() {
        given().header("X-Tenant-Id", MACHINE_TENANT)
                .when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("scopes_supported", Matchers.contains("openid", "email", "orders.read"));
    }

    @Test
    @DisplayName("/token: a registered scope the installation does not offer is invalid_scope; one it offers is issued")
    void tokenBoundedByTheInstallation() {
        machine().formParam("scope", "orders.read").when().post("/token")
                .then().statusCode(200).body("scope", Matchers.equalTo("orders.read"));
        machine().formParam("scope", "orders.write").when().post("/token")
                .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"));
    }

    @Test
    @DisplayName("/token: the realm narrows the installation's set, and never widens it")
    void tokenBoundedByInstallationAndRealm() {
        registry.declareScopes(TenantId.fromString(MACHINE_TENANT),
                ScopeCatalogue.declared(List.of("openid", "orders.write")));

        machine().formParam("scope", "orders.read").when().post("/token")
                .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"));
        machine().formParam("scope", "orders.write").when().post("/token")
                .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"));
    }

    @Test
    @DisplayName("/authorize: a registered person-scope the installation does not offer is redirected as invalid_scope")
    void authorizeBoundedByTheInstallation() {
        Response refused = authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid profile",
                "state-profile", null, s256(newVerifier()), "S256", "user-sub-offered");
        refused.then().statusCode(302);
        assertThat(queryOf(refused.getHeader("Location")))
                .containsEntry("error", "invalid_scope").doesNotContainKey("code");

        Response offered = authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid", "state-openid",
                null, s256(newVerifier()), "S256", "user-sub-offered");
        assertThat(queryOf(offered.getHeader("Location"))).containsKey("code");
    }
}
