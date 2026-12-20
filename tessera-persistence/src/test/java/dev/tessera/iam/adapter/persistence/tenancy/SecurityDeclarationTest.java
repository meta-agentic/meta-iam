package dev.tessera.iam.adapter.persistence.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("SecurityDeclaration — the shape of the operator's declaration")
class SecurityDeclarationTest {

    private static final UUID TENANT = UUID.fromString("7e5a0000-0000-4000-a000-00000000000a");
    private static final UUID FIXED = UUID.fromString("7e5a0000-0000-4000-a000-00000000000f");
    private static final UUID ZERO = new UUID(0L, 0L);

    private static SecurityDeclaration parse(String json) {
        return SecurityDeclaration.parse(json, Optional.empty());
    }

    @Test
    @DisplayName("a tenant entry carries its profile")
    void tenantProfile() {
        SecurityDeclaration declaration = parse(
                "{\"revision\": 3, \"tenants\": [{\"tenant\": \"" + TENANT + "\", \"profile\": \"standard\"}]}");
        assertThat(declaration.revision()).isEqualTo(3);
        assertThat(declaration.tenants())
                .containsExactly(new SecurityDeclaration.TenantEntry(TENANT, SecurityProfile.STANDARD));
    }

    @Test
    @DisplayName("a tenant entry may state its scope catalogue, or null to declare none")
    void tenantScopeCatalogue() {
        SecurityDeclaration declaration = parse("{\"revision\": 3, \"tenants\": [{\"tenant\": \"" + TENANT
                + "\", \"profile\": \"standard\", \"scopes\": [\"openid\", \"orders.read\", \"openid\"]}]}");
        assertThat(declaration.tenants().get(0).scopes())
                .isEqualTo(SecurityDeclaration.Stated.of(java.util.List.of("openid", "orders.read")));

        SecurityDeclaration cleared = parse("{\"revision\": 3, \"tenants\": [{\"tenant\": \"" + TENANT
                + "\", \"profile\": \"standard\", \"scopes\": null}]}");
        assertThat(cleared.tenants().get(0).scopes()).isEqualTo(SecurityDeclaration.Stated.of(null));
        assertThat(cleared.digest()).isNotEqualTo(declaration.digest());
        assertThat(parse("{\"revision\": 3, \"tenants\": [{\"tenant\": \"" + TENANT
                + "\", \"profile\": \"standard\"}]}").digest()).isNotEqualTo(cleared.digest());
    }

    @Test
    @DisplayName("a client entry states only the columns it names, the others stay absent")
    void clientStatesOnlyWhatItNames() {
        SecurityDeclaration declaration = parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"web\", \"sender_constraint\": \"mtls\"}]}");
        SecurityDeclaration.ClientEntry client = declaration.clients().get(0);
        assertThat(client.senderConstraint()).isEqualTo(SecurityDeclaration.Stated.of(SenderConstraint.MTLS));
        assertThat(client.userAudiences().stated()).isFalse();
        assertThat(client.resourceIdentifier().stated()).isFalse();
        assertThat(client.grantsValidAfter().stated()).isFalse();
    }

    @Test
    @DisplayName("an explicit null clears resource_identifier and grants_valid_after")
    void explicitNullClears() {
        SecurityDeclaration.ClientEntry client = parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"web\", \"resource_identifier\": null, \"grants_valid_after\": null}]}")
                .clients().get(0);
        assertThat(client.resourceIdentifier()).isEqualTo(SecurityDeclaration.Stated.of(null));
        assertThat(client.grantsValidAfter()).isEqualTo(SecurityDeclaration.Stated.of(null));
    }

    @Test
    @DisplayName("a list is emptied by stating it empty, and a repeated value counts once")
    void audiencesStatedEmpty() {
        SecurityDeclaration.ClientEntry client = parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"web\", \"user_audiences\": [\"https://a\", \"https://a\"]}]}")
                .clients().get(0);
        assertThat(client.userAudiences().value()).containsExactly("https://a");
    }

    @Test
    @DisplayName("grants_valid_after is an ISO-8601 instant")
    void grantsValidAfterParses() {
        SecurityDeclaration.ClientEntry client = parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"web\", \"grants_valid_after\": \"2026-12-09T08:00:00Z\"}]}")
                .clients().get(0);
        assertThat(client.grantsValidAfter().value()).isEqualTo(Instant.parse("2026-12-09T08:00:00Z"));
    }

    @Test
    @DisplayName("tenant defaults to the fixed tenant and baseline to the zero baseline")
    void defaults() {
        SecurityDeclaration.ClientEntry client = SecurityDeclaration.parse(
                "{\"revision\": 1, \"clients\": [{\"client_id\": \"web\"}]}", Optional.of(FIXED)).clients().get(0);
        assertThat(client.tenant()).isEqualTo(FIXED);
        assertThat(client.baseline()).isEqualTo(ZERO);
    }

    static Stream<Arguments> malformed() {
        String client = "\"tenant\": \"" + TENANT + "\", \"client_id\": \"web\"";
        return Stream.of(
                Arguments.of("not json", "{"),
                Arguments.of("a tenant's scopes that are not an array", "{\"revision\": 1, \"tenants\": [{\"tenant\": \""
                        + TENANT + "\", \"profile\": \"standard\", \"scopes\": \"openid\"}]}"),
                Arguments.of("a tenant's scope that is not a string", "{\"revision\": 1, \"tenants\": [{\"tenant\": \""
                        + TENANT + "\", \"profile\": \"standard\", \"scopes\": [\"openid\", 7]}]}"),
                Arguments.of("not an object", "[]"),
                Arguments.of("no revision", "{}"),
                Arguments.of("a fractional revision", "{\"revision\": 1.5}"),
                Arguments.of("a negative revision", "{\"revision\": -1}"),
                Arguments.of("a revision beyond a long", "{\"revision\": 9223372036854775808}"),
                Arguments.of("a repeated key", "{\"revision\": 1, \"revision\": 2}"),
                Arguments.of("a repeated key inside a client", "{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                        + "\", \"client_id\": \"web\", \"sender_constraint\": \"none\","
                        + " \"sender_constraint\": \"dpop\"}]}"),
                Arguments.of("trailing content", "{\"revision\": 1} {\"revision\": 2}"),
                Arguments.of("an unknown root field", "{\"revision\": 1, \"clientz\": []}"),
                Arguments.of("an unknown client field",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"sender_constrain\": \"dpop\"}]}"),
                Arguments.of("an unknown tenant field",
                        "{\"revision\": 1, \"tenants\": [{\"tenant\": \"" + TENANT + "\", \"profile\": \"standard\","
                                + " \"status\": \"active\"}]}"),
                Arguments.of("an unknown profile",
                        "{\"revision\": 1, \"tenants\": [{\"tenant\": \"" + TENANT + "\", \"profile\": \"strict\"}]}"),
                Arguments.of("a tenant with no profile",
                        "{\"revision\": 1, \"tenants\": [{\"tenant\": \"" + TENANT + "\"}]}"),
                Arguments.of("a tenant that is not a UUID",
                        "{\"revision\": 1, \"tenants\": [{\"tenant\": \"acme\", \"profile\": \"standard\"}]}"),
                Arguments.of("a client with no tenant and no fixed tenant",
                        "{\"revision\": 1, \"clients\": [{\"client_id\": \"web\"}]}"),
                Arguments.of("a client with no client_id",
                        "{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT + "\"}]}"),
                Arguments.of("an unknown sender constraint",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"sender_constraint\": \"bearer\"}]}"),
                Arguments.of("a cleared sender constraint",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"sender_constraint\": null}]}"),
                Arguments.of("audiences that are not an array",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"user_audiences\": \"https://a\"}]}"),
                Arguments.of("an audience that is not a string",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"user_audiences\": [1]}]}"),
                Arguments.of("a grants_valid_after that is not an instant",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"grants_valid_after\": \"yesterday\"}]}"),
                Arguments.of("a tenant declared twice",
                        "{\"revision\": 1, \"tenants\": [{\"tenant\": \"" + TENANT + "\", \"profile\": \"standard\"},"
                                + " {\"tenant\": \"" + TENANT + "\", \"profile\": \"standard\"}]}"),
                Arguments.of("a client declared twice",
                        "{\"revision\": 1, \"clients\": [{" + client + "}, {" + client + "}]}"),
                Arguments.of("an unknown authentication method",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"auth_method\": \"PRIVATE_KEY_JWT\"}]}"),
                Arguments.of("grants that are not an array",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"grants\": \"client_credentials\"}]}"),
                Arguments.of("a scope that is not a string",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"scopes\": [true]}]}"),
                Arguments.of("a key set that is not an object",
                        "{\"revision\": 1, \"clients\": [{" + client + ", \"jwks\": \"{}\"}]}"),
                Arguments.of("one workload identity declared for two clients",
                        "{\"revision\": 1, \"clients\": [{" + client + ", " + WORKLOAD + "}, {\"tenant\": \""
                                + TENANT + "\", \"client_id\": \"other\", " + WORKLOAD + "}]}"));
    }

    private static final String WORKLOAD =
            "\"assertion_issuer\": \"https://workloads.example\", \"assertion_subject\": \"gateway\"";

    @Test
    @DisplayName("a client entry carries the registration of a client to create")
    void registrationIsParsed() {
        SecurityDeclaration.ClientEntry client = parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"gateway\", \"sender_constraint\": \"dpop\","
                + " \"auth_method\": \"workload_identity\", \"grants\": [\"client_credentials\"],"
                + " \"scopes\": [\"orders.read\", \"orders.read\"], \"audiences\": [\"https://orders.example\"], "
                + WORKLOAD + "}]}").clients().get(0);
        SecurityDeclaration.Registration registration = client.registration();
        assertThat(registration.authMethod().value()).isEqualTo(ClientAuthMethod.WORKLOAD_IDENTITY);
        assertThat(registration.grants().value()).containsExactly("client_credentials");
        assertThat(registration.scopes().value()).containsExactly("orders.read");
        assertThat(registration.audiences().value()).containsExactly("https://orders.example");
        assertThat(registration.assertionIssuer().value()).isEqualTo("https://workloads.example");
        assertThat(registration.assertionSubject().value()).isEqualTo("gateway");
        assertThat(registration.jwks().stated()).isFalse();
    }

    @Test
    @DisplayName("an entry with no registration field registers nothing")
    void noRegistration() {
        SecurityDeclaration.ClientEntry client = parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"web\", \"sender_constraint\": \"dpop\"}]}").clients().get(0);
        assertThat(client.registration().isEmpty()).isTrue();
    }

    @ParameterizedTest(name = "declaring a secret as {0} fails startup, and the secret is not repeated")
    @ValueSource(strings = {"client_secret", "secret", "secret_hash", "password"})
    void declaringASecretFails(String field) {
        assertThatThrownBy(() -> parse("{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT
                + "\", \"client_id\": \"gateway\", \"" + field + "\": \"hunter2-do-not-log\"}]}"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("a secret is never declared")
                .hasMessageContaining(field)
                .hasMessageNotContaining("hunter2-do-not-log");
    }

    @Test
    @DisplayName("a key set's digest does not depend on the order of its members")
    void keySetDigestIgnoresMemberOrder() {
        String one = "{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT + "\", \"client_id\": \"k\","
                + " \"jwks\": {\"keys\": [{\"kty\": \"EC\", \"crv\": \"P-256\", \"x\": \"a\", \"y\": \"b\"}]}}]}";
        String other = "{\"revision\": 1, \"clients\": [{\"tenant\": \"" + TENANT + "\", \"client_id\": \"k\","
                + " \"jwks\": {\"keys\": [{\"y\": \"b\", \"x\": \"a\", \"crv\": \"P-256\", \"kty\": \"EC\"}]}}]}";
        assertThat(parse(one).digest()).isEqualTo(parse(other).digest());
        assertThat(parse(one).clients().get(0).registration().jwks().value())
                .isEqualTo("{\"keys\":[{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"a\",\"y\":\"b\"}]}");
    }

    /**
     * A declaration that creates nothing keeps the digest it had before a declaration could create a
     * client: the value below was computed by the release that only updated clients, so a deployment
     * upgrading with the same file and revision is not refused as different content.
     */
    @Test
    @DisplayName("a declaration that creates nothing keeps the digest of the release before creation")
    void digestOfAnUpdateOnlyDeclarationIsUnchanged() {
        SecurityDeclaration declaration = parse("{\"revision\": 4, \"tenants\": [{\"tenant\": \"" + TENANT
                + "\", \"profile\": \"standard\"}], \"clients\": [{\"tenant\": \"" + TENANT + "\", \"client_id\": \"web\","
                + " \"sender_constraint\": \"dpop\", \"user_audiences\": [\"https://api.example.com\"],"
                + " \"resource_identifier\": null, \"grants_valid_after\": \"2026-12-09T08:00:00Z\"}]}");
        assertThat(declaration.digest())
                .isEqualTo("669c9941e99b2268e0c6c68fddc5b32957d4364bcac487308ec0ba6623c137c8");
    }

    @ParameterizedTest(name = "{0} fails startup")
    @MethodSource("malformed")
    void malformedFailsStartup(String name, String json) {
        assertThatThrownBy(() -> parse(json)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("security declaration");
    }

    @Test
    @DisplayName("a declaration with no entries is valid")
    void emptyIsValid() {
        SecurityDeclaration declaration = parse("{\"revision\": 0}");
        assertThat(declaration.tenants()).isEmpty();
        assertThat(declaration.clients()).isEqualTo(List.of());
    }

    @Test
    @DisplayName("an unreadable file fails startup, naming the file")
    void unreadableFileFails() {
        assertThatThrownBy(() -> TenantRegistration.readDeclaration(
                Optional.of("/nonexistent/declaration.json"), Optional.empty(), 1024))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("/nonexistent/declaration.json");
    }

    @Test
    @DisplayName("a file larger than the cap fails startup")
    void oversizedFileFails() throws java.io.IOException {
        java.nio.file.Path file = java.nio.file.Files.createTempFile("declaration", ".json");
        try {
            java.nio.file.Files.writeString(file, "{\"revision\": 1}");
            assertThatThrownBy(() -> TenantRegistration.readDeclaration(
                    Optional.of(file.toString()), Optional.empty(), 5))
                    .isInstanceOf(IllegalStateException.class).hasMessageContaining("declaration-max-bytes");
            assertThat(TenantRegistration.readDeclaration(Optional.of(file.toString()), Optional.empty(), 1024))
                    .isPresent();
        } finally {
            java.nio.file.Files.delete(file);
        }
    }

    @Test
    @DisplayName("no file named is no declaration")
    void noFile() {
        assertThat(TenantRegistration.readDeclaration(Optional.of("  "), Optional.empty(), 1024)).isEmpty();
    }
}
