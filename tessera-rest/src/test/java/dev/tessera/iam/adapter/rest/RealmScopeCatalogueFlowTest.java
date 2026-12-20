// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeClientSecretVerifier;
import dev.tessera.iam.adapter.rest.support.FakeTenantRegistry;
import dev.tessera.iam.adapter.rest.support.FakeUserProfiles;
import dev.tessera.iam.domain.authflow.UserProfile;
import dev.tessera.iam.adapter.rest.support.TestClientCertificate;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.junit.QuarkusTest;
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
 * A realm's scope catalogue over HTTP: a requested scope outside it is {@code invalid_scope} at
 * {@code /token} (RFC 6749 §5.2) and at {@code /authorize} (RFC 6749 §4.1.2.1), even when the client
 * is registered for it, and a granted scope it no longer offers releases no ID token claim. One
 * realm's catalogue never changes another's. In multi-tenant mode discovery publishes the
 * installation's set, not a realm's.
 */
@QuarkusTest
@DisplayName("A realm's scope catalogue — enforced at /token and /authorize and in the ID token, per realm")
class RealmScopeCatalogueFlowTest extends AuthorizationCodeFlowSupport {

    private static final String MACHINE_TENANT = FakeClientRepository.MACHINE_TENANT;

    @Inject
    FakeTenantRegistry registry;

    @AfterEach
    void restore() {
        registry.restore(TenantId.fromString(MACHINE_TENANT));
        registry.restore(TenantId.fromString(TENANT));
    }

    private void declare(String tenant, String... scopes) {
        registry.declareScopes(TenantId.fromString(tenant), ScopeCatalogue.declared(List.of(scopes)));
    }

    private static List<String> scopesSupported(String tenant) {
        return given().header("X-Tenant-Id", tenant)
                .when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .extract().jsonPath().getList("scopes_supported", String.class);
    }

    private static RequestSpecification machine(String tenant) {
        return given().config(noFollow())
                .header("X-Tenant-Id", tenant)
                .header("X-Client-Certificate", TestClientCertificate.PEM)
                .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                        (FakeClientRepository.MACHINE_CLIENT_ID + ":" + FakeClientSecretVerifier.CORRECT_SECRET)
                                .getBytes(StandardCharsets.UTF_8)))
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials");
    }

    @Test
    @DisplayName("multi-tenant discovery publishes the installation's set, the same for every realm, until per-realm documents exist")
    void multiTenantDiscoveryPublishesTheInstallationSet() {
        declare(MACHINE_TENANT, "openid", "orders.read");

        assertThat(scopesSupported(MACHINE_TENANT)).containsExactly("openid", "profile", "email");
        assertThat(scopesSupported(TENANT)).containsExactly("openid", "profile", "email");
    }

    @Inject
    FakeUserProfiles userProfiles;

    @Test
    @DisplayName("a scope the realm stops offering after the grant releases no claim in the ID token")
    void idTokenReleasesOnlyOfferedScopes() {
        String subject = "user-sub-narrowed";
        userProfiles.set(subject, new UserProfile("ada@example.com", true, "Ada Lovelace"));
        try {
            String verifier = newVerifier();
            Response authorized = authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI,
                    "openid email profile", "state-narrowed", null, s256(verifier), "S256", subject);
            String code = queryOf(authorized.getHeader("Location")).get("code");
            assertThat(code).isNotNull();

            declare(TENANT, "openid", "profile");
            Response token = given().config(noFollow())
                    .header("X-Tenant-Id", TENANT)
                    .header("DPoP", dpop.proof(TOKEN_ENDPOINT))
                    .contentType("application/x-www-form-urlencoded")
                    .formParam("grant_type", "authorization_code")
                    .formParam("code", code)
                    .formParam("redirect_uri", REDIRECT_URI)
                    .formParam("client_id", FakeClientRepository.PUBLIC_CLIENT_ID)
                    .formParam("code_verifier", verifier)
                    .when().post("/token");
            token.then().statusCode(200);
            assertThat(jsonPart(token.jsonPath().getString("id_token"), 1))
                    .containsEntry("name", "Ada Lovelace")
                    .doesNotContainKeys("email", "email_verified");
        } finally {
            userProfiles.clear(subject);
        }
    }

    @Test
    @DisplayName("/token: a registered scope outside the realm's catalogue is invalid_scope, and so is a default outside it")
    void tokenRefusesAScopeOutsideTheCatalogue() {
        declare(MACHINE_TENANT, "openid", "orders.read");

        machine(MACHINE_TENANT).formParam("scope", "orders.read").when().post("/token")
                .then().statusCode(200).body("scope", Matchers.equalTo("orders.read"));
        machine(MACHINE_TENANT).formParam("scope", "orders.write").when().post("/token")
                .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"))
                .body("access_token", Matchers.nullValue());
        machine(MACHINE_TENANT).when().post("/token")
                .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"));
    }

    @Test
    @DisplayName("/token: another realm's catalogue leaves this realm's grant as it was")
    void anotherRealmsCatalogueChangesNothing() {
        declare(TENANT, "openid");

        machine(MACHINE_TENANT).when().post("/token")
                .then().statusCode(200).body("scope", Matchers.equalTo("orders.read orders.write"));
    }

    private static void assertInvalidScope(Response response, String state) {
        response.then().statusCode(302);
        Map<String, String> query = queryOf(response.getHeader("Location"));
        assertThat(response.getHeader("Location")).startsWith(REDIRECT_URI + "?");
        assertThat(query).containsEntry("error", "invalid_scope").containsEntry("state", state)
                .doesNotContainKey("code");
    }

    @Test
    @DisplayName("/authorize: a registered scope outside the realm's catalogue is redirected as invalid_scope, signed in or out")
    void authorizeRefusesAScopeOutsideTheCatalogue() {
        declare(TENANT, "openid", "email");

        assertInvalidScope(authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid profile",
                "state-out", null, s256(newVerifier()), "S256", null), "state-out");
        assertInvalidScope(authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid profile",
                "state-in", null, s256(newVerifier()), "S256", "user-sub-catalogue"), "state-in");

        Response inside = authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid", "state-ok",
                null, s256(newVerifier()), "S256", "user-sub-catalogue");
        assertThat(queryOf(inside.getHeader("Location"))).containsKey("code");
    }

    @Test
    @DisplayName("/authorize: another realm's catalogue leaves this realm's requests as they were")
    void authorizeInAnotherRealmIsUnchanged() {
        declare(MACHINE_TENANT, "openid");

        Response response = authorize(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid profile",
                "state-other", null, s256(newVerifier()), "S256", "user-sub-catalogue");
        assertThat(queryOf(response.getHeader("Location"))).doesNotContainKey("error");
    }
}
