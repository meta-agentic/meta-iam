package dev.tessera.iam.adapter.rest.tenancy;

import static io.restassured.RestAssured.given;

import dev.tessera.iam.adapter.rest.support.FakeTenantRegistry;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import java.util.List;
import java.util.Map;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * In single-tenant mode the one realm is the document's, so discovery publishes the installation's
 * scope set narrowed by that realm's catalogue (RFC 8414 §2, OpenID Connect Discovery 1.0 §3).
 */
@QuarkusTest
@TestProfile(SingleTenantScopesTest.FixedTenantOffering.class)
@DisplayName("Single-tenant discovery — scopes_supported is the installation's set narrowed by the realm")
class SingleTenantScopesTest {

    static final String FIXED = "44444444-4444-4444-8444-444444444444";

    public static class FixedTenantOffering implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("iam.tenancy.fixed-tenant", FIXED,
                    "iam.oidc.scopes-offered", "openid,profile,email,orders.read");
        }
    }

    @Inject
    FakeTenantRegistry registry;

    @AfterEach
    void restore() {
        registry.restore(TenantId.fromString(FIXED));
    }

    @Test
    @DisplayName("with no realm catalogue, the installation's set")
    void installationSet() {
        given().when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("scopes_supported", Matchers.contains("openid", "profile", "email", "orders.read"));
    }

    @Test
    @DisplayName("with a realm catalogue, the intersection: a realm never widens the installation's set")
    void installationNarrowedByTheRealm() {
        registry.declareScopes(TenantId.fromString(FIXED),
                ScopeCatalogue.declared(List.of("openid", "orders.read", "billing.read")));

        given().when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("scopes_supported", Matchers.contains("openid", "orders.read"));
    }
}
