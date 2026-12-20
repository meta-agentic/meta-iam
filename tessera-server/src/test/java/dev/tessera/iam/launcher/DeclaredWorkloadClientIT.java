package dev.tessera.iam.launcher;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.tessera.iam.adapter.persistence.signingkey.KeyRotationService;
import dev.tessera.iam.adapter.rest.token.InMemoryIssuerJwks;
import dev.tessera.iam.domain.signingkey.KeyId;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A client the operator's declaration creates authenticates at {@code POST /token} (ADR-IAM-009 D5,
 * "Creating a client"): the full assembly boots over PostgreSQL with a declaration file naming a
 * workload-identity client that does not exist, the startup step creates it as the administrative
 * role, and the workload then obtains a {@code client_credentials} token with the token its platform
 * issued it, keyless, as in the keyless client authentication flow of the REST module. Nothing seeds
 * the client by SQL: the declaration is the only writer of it.
 */
@QuarkusTest
@TestProfile(DeclaredWorkloadClientIT.Profile.class)
@QuarkusTestResource(value = PostgresLauncherTestResource.class, restrictToAnnotatedClass = true)
@DisplayName("A workload-identity client created by the operator's declaration authenticates at /token, keyless")
class DeclaredWorkloadClientIT {

    static final String TENANT = "5d0c1a2b-7e4f-4c3a-9b8d-1f2e3d4c5b6a";
    /** A second realm, registered with no scope catalogue: what the first declares must not reach it. */
    static final String OTHER_TENANT = "5d0c1a2b-7e4f-4c3a-9b8d-1f2e3d4c5b6b";
    static final String PLATFORM = "https://platform.test.example";
    static final String SUBJECT = "gateway-workload";
    static final String CLIENT_ID = "gateway";
    static final String AUDIENCE = "https://orders.example";
    private static final String JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    /**
     * The database-backed assembly, with the tenant registered, the installation offering orders.read, the
     * platform trusted and the declaration named.
     */
    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            Map<String, String> config = new HashMap<>(new DatabaseBackedProfile().getConfigOverrides());
            config.put("iam.tenancy.registered-tenants", TENANT + "," + OTHER_TENANT);
            config.put("iam.security.declaration-file", declarationFile().toString());
            config.put("iam.oidc.scopes-offered", "openid,profile,email,orders.read");
            String trusted = "iam.client-assertion.trusted-issuers.platform.";
            config.put(trusted + "issuer", PLATFORM);
            config.put(trusted + "jwks-uri", PLATFORM + "/jwks");
            config.put(trusted + "max-lifetime", "PT1H");
            config.put(trusted + "require-jti", "false");
            config.put(trusted + "enforce-single-use", "false");
            return config;
        }

        @Override
        public Set<Class<?>> getEnabledAlternatives() {
            return Set.of(InMemoryIssuerJwks.class);
        }

        /**
         * The operator's file: the realm's scope catalogue, and one gateway client per tenant, keyless, for
         * client_credentials, within that catalogue.
         */
        private static Path declarationFile() {
            try {
                Path file = Files.createTempFile("security-declaration", ".json");
                file.toFile().deleteOnExit();
                Files.writeString(file, """
                        {"revision": 1,
                         "tenants": [{"tenant": "%s", "profile": "standard", "scopes": ["openid", "orders.read"]}],
                         "clients": [{"tenant": "%s", "client_id": "%s", "sender_constraint": "dpop",
                                      "auth_method": "workload_identity", "grants": ["client_credentials"],
                                      "scopes": ["orders.read"], "audiences": ["%s"],
                                      "assertion_issuer": "%s", "assertion_subject": "%s"}]}
                        """.formatted(TENANT, TENANT, CLIENT_ID, AUDIENCE, PLATFORM, SUBJECT));
                return file;
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }

    @Inject
    KeyRotationService rotation;

    @ConfigProperty(name = "quarkus.datasource.jdbc.url")
    String jdbcUrl;

    @ConfigProperty(name = "iam.oidc.issuer")
    String issuer;

    private static boolean keyed;

    /** The realm signs with an ACTIVE key; minted once, as an operator's key rotation would. */
    @BeforeEach
    void activeSigningKey() {
        if (keyed) {
            return;
        }
        RealmKey realm = new RealmKey(new TenantId(UUID.fromString(TENANT)), new BaselineId(new UUID(0L, 0L)));
        KeyId kid = KeyId.of("declared-client-kid");
        rotation.mintPending(realm, kid)
                .chain(() -> rotation.promoteToActive(realm, kid, Instant.now()))
                .await().atMost(Duration.ofSeconds(30));
        keyed = true;
    }

    /** What the platform issues its workload: tessera's issuer as the audience, no {@code jti}. */
    private String platformToken(String subject) {
        Instant now = Instant.now();
        return InMemoryIssuerJwks.sign(new JWTClaimsSet.Builder()
                .issuer(PLATFORM)
                .subject(subject)
                .audience(issuer)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(10))))
                .build());
    }

    private Response present(String assertion, ECKey proofKey) {
        return present(assertion, proofKey, null);
    }

    private Response present(String assertion, ECKey proofKey, String scope) {
        io.restassured.specification.RequestSpecification request = given();
        if (scope != null) {
            request = request.formParam("scope", scope);
        }
        return request
                .header("X-Tenant-Id", TENANT)
                .header("DPoP", proof(proofKey, issuer.replaceAll("/+$", "") + "/token"))
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", CLIENT_ID)
                .formParam("client_assertion_type", JWT_BEARER)
                .formParam("client_assertion", assertion)
                .when().post("/token");
    }

    @Test
    @DisplayName("the platform's token for the declared workload gets a DPoP-bound token with the declared scope and audience")
    void declaredWorkloadClientGetsAToken() throws Exception {
        ECKey proofKey = new ECKeyGenerator(Curve.P_256).generate();
        Response response = present(platformToken(SUBJECT), proofKey);
        response.then().statusCode(200).body("token_type", Matchers.equalTo("DPoP"));

        String payload = new String(Base64.getUrlDecoder().decode(
                response.jsonPath().getString("access_token").split("\\.")[1]), StandardCharsets.UTF_8);
        JWTClaimsSet claims = JWTClaimsSet.parse(payload);
        assertThat(claims.getSubject()).isEqualTo(CLIENT_ID);
        assertThat(claims.getStringClaim("client_id")).isEqualTo(CLIENT_ID);
        assertThat(claims.getAudience()).containsExactly(AUDIENCE);
        assertThat(claims.getStringClaim("scope")).isEqualTo("orders.read");
        assertThat(claims.getJSONObjectClaim("cnf"))
                .containsEntry("jkt", proofKey.toPublicJWK().computeThumbprint().toString());
    }

    @Test
    @DisplayName("the platform's token for another workload is refused: the trust is the declared subject")
    void anotherWorkloadIsRefused() throws Exception {
        present(platformToken("someone-else"), new ECKeyGenerator(Curve.P_256).generate())
                .then().statusCode(401).body("error", Matchers.equalTo("invalid_client"));
    }

    @Test
    @DisplayName("in multi-tenant mode discovery publishes the installation's set, whatever a realm declares")
    void multiTenantDiscoveryPublishesTheInstallationSet() {
        given().header("X-Tenant-Id", TENANT)
                .when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("scopes_supported", Matchers.contains("openid", "profile", "email", "orders.read"));
        given().header("X-Tenant-Id", OTHER_TENANT)
                .when().get("/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("scopes_supported", Matchers.contains("openid", "profile", "email", "orders.read"));
    }

    /**
     * A scope the realm does not serve is refused at {@code /token} even when the client is registered
     * for it: here a raw SQL write, which the declaration would have refused, gives the gateway one.
     */
    @Test
    @DisplayName("a scope registered on the client but outside its realm's catalogue is invalid_scope at /token")
    void scopeOutsideTheCatalogueIsRefusedAtToken() throws Exception {
        setGatewayScopes("orders.read orders.admin");
        try {
            present(platformToken(SUBJECT), new ECKeyGenerator(Curve.P_256).generate(), "orders.admin")
                    .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"))
                    .body("access_token", Matchers.nullValue());
            present(platformToken(SUBJECT), new ECKeyGenerator(Curve.P_256).generate(), null)
                    .then().statusCode(400).body("error", Matchers.equalTo("invalid_scope"));
            present(platformToken(SUBJECT), new ECKeyGenerator(Curve.P_256).generate(), "orders.read")
                    .then().statusCode(200).body("scope", Matchers.equalTo("orders.read"));
        } finally {
            setGatewayScopes("orders.read");
        }
    }

    /** Writes the gateway's registered scopes as the administrative role, outside the declaration. */
    private void setGatewayScopes(String scopes) throws java.sql.SQLException {
        try (java.sql.Connection migrator = java.sql.DriverManager.getConnection(jdbcUrl, "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            try (java.sql.PreparedStatement bind = migrator.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
                bind.setString(1, TENANT);
                bind.execute();
            }
            try (java.sql.PreparedStatement update = migrator.prepareStatement(
                    "UPDATE oauth_client SET allowed_scopes = ? WHERE client_key = ?")) {
                update.setString(1, scopes);
                update.setString(2, CLIENT_ID);
                assertThat(update.executeUpdate()).isEqualTo(1);
            }
            migrator.commit();
        }
    }

    /** A DPoP proof (RFC 9449) for {@code POST htu}. */
    private static String proof(ECKey key, String htu) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256)
                    .type(new JOSEObjectType("dpop+jwt")).jwk(key.toPublicJWK()).build(),
                    new JWTClaimsSet.Builder()
                            .jwtID(UUID.randomUUID().toString())
                            .claim("htm", "POST")
                            .claim("htu", htu)
                            .issueTime(new Date())
                            .build());
            jwt.sign(new ECDSASigner(key));
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException("cannot mint the DPoP proof", e);
        }
    }
}
