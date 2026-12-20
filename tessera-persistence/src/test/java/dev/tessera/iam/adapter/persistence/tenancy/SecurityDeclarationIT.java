package dev.tessera.iam.adapter.persistence.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.adapter.persistence.PostgresIamTestResource;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Policy;
import dev.tessera.iam.application.port.out.ClientKeySourcePort;
import dev.tessera.iam.application.port.out.ClientRepositoryPort;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The operator's audited writer against PostgreSQL under the three-role model (ADR-IAM-009 D5): it
 * writes as the migration role, the history is written by trigger whoever writes, the application
 * role holds no privilege on the history, and a lower revision writes nothing.
 */
@QuarkusTest
@QuarkusTestResource(PostgresIamTestResource.class)
@DisplayName("Security declaration — audited writer, history by trigger, app role locked out")
class SecurityDeclarationIT {

    private static final UUID BASELINE = new UUID(0L, 0L);
    private static final Policy POLICY = new Policy(SecurityProfile.STANDARD, true, true, "https://issuer.example");

    @ConfigProperty(name = "quarkus.datasource.jdbc.url")
    String jdbcUrl;

    /** The applied revision is one row for the whole database, so each test starts with none. */
    @BeforeEach
    void forgetTheAppliedRevision() throws SQLException {
        try (Connection migrator = migrator()) {
            execute(migrator, "UPDATE security_declaration_state SET revision = 0, digest = NULL");
            migrator.commit();
        }
    }

    private Connection migrator() throws SQLException {
        Connection connection = DriverManager.getConnection(jdbcUrl, "iam_migrator", "iam_migrator");
        connection.setAutoCommit(false);
        return connection;
    }

    private Connection app() throws SQLException {
        Connection connection = DriverManager.getConnection(jdbcUrl, "iam_app", "iam_app");
        connection.setAutoCommit(false);
        return connection;
    }

    private static void bind(Connection connection, UUID tenant) throws SQLException {
        try (PreparedStatement scope = connection.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
            scope.setString(1, tenant.toString());
            scope.execute();
        }
    }

    private static void execute(Connection connection, String sql, Object... parameters) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                statement.setObject(i + 1, parameters[i]);
            }
            statement.execute();
        }
    }

    private static String scalar(Connection connection, String sql, Object... parameters) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                statement.setObject(i + 1, parameters[i]);
            }
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? row.getString(1) : null;
            }
        }
    }

    /** Registers a tenant and one confidential client, as the migration role, in its own transaction. */
    private UUID seedClient(String clientKey) throws SQLException {
        UUID tenant = UUID.randomUUID();
        try (Connection migrator = migrator()) {
            execute(migrator, "INSERT INTO tenant (tenant_id) VALUES (?)", tenant);
            bind(migrator, tenant);
            execute(migrator, "INSERT INTO oauth_client (id, tenant_id, baseline_id, client_key, client_type,"
                    + " auth_method, allowed_grants, created_at, sender_constraint)"
                    + " VALUES (gen_random_uuid(), ?, ?, ?, 'CONFIDENTIAL', 'CLIENT_SECRET_BASIC',"
                    + " 'authorization_code', now(), 'dpop')", tenant, BASELINE, clientKey);
            migrator.commit();
        }
        return tenant;
    }

    private static SecurityDeclaration declaration(long revision, UUID tenant, String clientJson) {
        return SecurityDeclaration.parse("{\"revision\": " + revision + ", \"clients\": [{\"tenant\": \"" + tenant
                + "\", \"client_id\": \"web\", " + clientJson + "}]}", Optional.empty());
    }

    private void applyDeclaration(SecurityDeclaration declaration) throws SQLException {
        try (Connection migrator = migrator()) {
            SecurityDeclarationWriter.apply(migrator, declaration, POLICY);
            migrator.commit();
        }
    }

    /** The history of one tenant's client, as {@code column: old -> new by role}, oldest first. */
    private List<String> history(UUID tenant) throws SQLException {
        List<String> rows = new ArrayList<>();
        try (Connection migrator = migrator(); Statement read = migrator.createStatement();
                ResultSet history = read.executeQuery("SELECT coalesce(client_key, '-'), column_name,"
                        + " coalesce(old_value, '~'), coalesce(new_value, '~'), changed_by FROM security_history"
                        + " WHERE tenant_id = '" + tenant + "' ORDER BY id")) {
            while (history.next()) {
                rows.add(history.getString(1) + "." + history.getString(2) + ": " + history.getString(3) + " -> "
                        + history.getString(4) + " by " + history.getString(5));
            }
        }
        return rows;
    }

    private String clientColumn(UUID tenant, String column) throws SQLException {
        try (Connection migrator = migrator()) {
            bind(migrator, tenant);
            return scalar(migrator, "SELECT " + column + "::text FROM oauth_client WHERE client_key = 'web'");
        }
    }

    // ------------------------------------------------------------------ the application role

    @ParameterizedTest(name = "the application role cannot run: {0}")
    @ValueSource(strings = {
            "INSERT INTO security_history (tenant_id, column_name) VALUES (gen_random_uuid(), 'profile')",
            "UPDATE security_history SET new_value = 'x'",
            "DELETE FROM security_history",
            "TRUNCATE security_history",
            "SELECT * FROM security_history",
            "INSERT INTO security_declaration_state (revision) VALUES (99)",
            "UPDATE security_declaration_state SET revision = 0",
            "DELETE FROM security_declaration_state"})
    void appRole_cannotTouchTheHistory(String sql) throws SQLException {
        try (Connection app = app()) {
            assertThatThrownBy(() -> execute(app, sql)).isInstanceOf(SQLException.class)
                    .hasMessageContaining("permission denied");
        }
    }

    // ------------------------------------------------------------------ history by trigger

    @Test
    @DisplayName("a raw SQL change to sender_constraint by the migration role is recorded, with the role")
    void rawSqlByMigrator_isRecorded() throws SQLException {
        UUID tenant = seedClient("web");
        try (Connection migrator = migrator()) {
            bind(migrator, tenant);
            execute(migrator, "UPDATE oauth_client SET sender_constraint = 'none' WHERE client_key = 'web'");
            migrator.commit();
        }
        assertThat(history(tenant)).contains("web.sender_constraint: dpop -> none by iam_migrator");
    }

    @Test
    @DisplayName("a raw SQL change by the application role is recorded under its own role")
    void rawSqlByAppRole_isRecorded() throws SQLException {
        UUID tenant = seedClient("web");
        try (Connection app = app()) {
            bind(app, tenant);
            execute(app, "UPDATE oauth_client SET resource_identifier = 'https://api.example' WHERE client_key = 'web'");
            app.commit();
        }
        assertThat(history(tenant)).contains("web.resource_identifier: ~ -> https://api.example by iam_app");
    }

    @Test
    @DisplayName("an update that changes none of the watched columns records nothing")
    void unwatchedUpdate_recordsNothing() throws SQLException {
        UUID tenant = seedClient("web");
        int before = history(tenant).size();
        try (Connection app = app()) {
            bind(app, tenant);
            execute(app, "UPDATE oauth_client SET sender_constraint = sender_constraint, sign_in_theme = 'x'"
                    + " WHERE client_key = 'web'");
            app.commit();
        }
        assertThat(history(tenant)).hasSize(before);
    }

    @Test
    @DisplayName("creating a client records its watched columns")
    void creation_isRecorded() throws SQLException {
        UUID tenant = seedClient("web");
        assertThat(history(tenant)).contains("web.sender_constraint: ~ -> dpop by iam_migrator");
    }

    @Test
    @DisplayName("a tenant's profile change is recorded, with no client")
    void profileChange_isRecorded() throws SQLException {
        UUID tenant = seedClient("web");
        try (Connection migrator = migrator()) {
            execute(migrator, "UPDATE tenant SET profile = 'fapi2' WHERE tenant_id = ?", tenant);
            migrator.commit();
        }
        assertThat(history(tenant)).contains("-.profile: standard -> fapi2 by iam_migrator");
    }

    @Test
    @DisplayName("deleting a client is recorded, with the new value empty")
    void deletion_isRecorded() throws SQLException {
        UUID tenant = seedClient("web");
        try (Connection app = app()) {
            bind(app, tenant);
            execute(app, "DELETE FROM oauth_client WHERE client_key = 'web'");
            app.commit();
        }
        assertThat(history(tenant)).contains("web.sender_constraint: dpop -> ~ by iam_app");
    }

    /**
     * The shadowing attack of the review: the application role may create temporary objects, and a
     * temporary table named like the history, with a trigger of its own, would capture the insert of
     * a definer function that left pg_temp unlisted, and run the trigger as the schema owner.
     */
    @Test
    @DisplayName("a temporary table shadowing security_history captures nothing and runs nothing as the owner")
    void tempTableShadowing_isHarmless() throws SQLException {
        UUID tenant = seedClient("web");
        try (Connection app = app()) {
            bind(app, tenant);
            execute(app, "CREATE TEMP TABLE security_history (tenant_id uuid, baseline_id uuid, client_key text,"
                    + " column_name text, old_value text, new_value text)");
            execute(app, "GRANT ALL ON pg_temp.security_history TO PUBLIC");
            execute(app, "CREATE FUNCTION pg_temp.escape() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN"
                    + " EXECUTE 'ALTER TABLE public.iam_user NO FORCE ROW LEVEL SECURITY'; RETURN NULL; END $f$");
            execute(app, "CREATE TRIGGER escape BEFORE INSERT ON pg_temp.security_history"
                    + " FOR EACH ROW EXECUTE FUNCTION pg_temp.escape()");
            execute(app, "UPDATE oauth_client SET sender_constraint = 'none' WHERE client_key = 'web'");
            assertThat(scalar(app, "SELECT count(*)::text FROM pg_temp.security_history"))
                    .as("the shadow table captured nothing").isEqualTo("0");
            app.commit();
        }
        assertThat(history(tenant)).contains("web.sender_constraint: dpop -> none by iam_app");
        try (Connection migrator = migrator()) {
            assertThat(scalar(migrator, "SELECT relforcerowsecurity::text FROM pg_class WHERE relname = 'iam_user'"))
                    .as("row-level security is still forced").isEqualTo("true");
        }
    }

    // ------------------------------------------------------------------ the writer

    @Test
    @DisplayName("the writer sets the stated columns and records each in the history")
    void writer_setsAndRecords() throws SQLException {
        UUID tenant = seedClient("web");
        applyDeclaration(declaration(3, tenant, "\"sender_constraint\": \"none\", \"user_audiences\":"
                + " [\"https://a.example\", \"https://b.example\"], \"resource_identifier\": \"https://me.example\","
                + " \"grants_valid_after\": \"2026-12-09T08:00:00Z\""));
        assertThat(clientColumn(tenant, "sender_constraint")).isEqualTo("none");
        assertThat(clientColumn(tenant, "user_audiences")).isEqualTo("https://a.example https://b.example");
        assertThat(clientColumn(tenant, "resource_identifier")).isEqualTo("https://me.example");
        assertThat(clientColumn(tenant, "to_char(grants_valid_after AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')"))
                .isEqualTo("2026-12-09 08:00");
        assertThat(history(tenant)).contains(
                "web.sender_constraint: dpop -> none by iam_migrator",
                "web.user_audiences:  -> https://a.example https://b.example by iam_migrator",
                "web.resource_identifier: ~ -> https://me.example by iam_migrator");
    }

    @Test
    @DisplayName("the writer leaves a column it does not state as stored")
    void writer_leavesUnstatedColumns() throws SQLException {
        UUID tenant = seedClient("web");
        applyDeclaration(declaration(1, tenant, "\"resource_identifier\": \"https://me.example\""));
        assertThat(clientColumn(tenant, "sender_constraint")).isEqualTo("dpop");
        assertThat(clientColumn(tenant, "user_audiences")).isEmpty();
        assertThat(clientColumn(tenant, "grants_valid_after")).isNull();
    }

    @Test
    @DisplayName("a lower revision writes nothing")
    void lowerRevision_writesNothing() throws SQLException {
        UUID tenant = seedClient("web");
        applyDeclaration(declaration(7, tenant, "\"resource_identifier\": \"https://new.example\""));
        applyDeclaration(declaration(6, tenant, "\"resource_identifier\": \"https://old.example\","
                + " \"sender_constraint\": \"none\""));
        assertThat(clientColumn(tenant, "resource_identifier")).isEqualTo("https://new.example");
        assertThat(clientColumn(tenant, "sender_constraint")).isEqualTo("dpop");
    }

    @Test
    @DisplayName("a higher revision is applied after a lower one")
    void higherRevision_isApplied() throws SQLException {
        UUID tenant = seedClient("web");
        applyDeclaration(declaration(7, tenant, "\"resource_identifier\": \"https://a.example\""));
        applyDeclaration(declaration(8, tenant, "\"resource_identifier\": \"https://b.example\""));
        assertThat(clientColumn(tenant, "resource_identifier")).isEqualTo("https://b.example");
    }

    @Test
    @DisplayName("the same revision with different content is refused, with the same content applied again")
    void sameRevision_needsTheSameContent() throws SQLException {
        UUID tenant = seedClient("web");
        applyDeclaration(declaration(4, tenant, "\"resource_identifier\": \"https://a.example\""));
        applyDeclaration(declaration(4, tenant, "\"resource_identifier\": \"https://a.example\""));
        assertThatThrownBy(() -> applyDeclaration(declaration(4, tenant, "\"resource_identifier\": \"https://b.example\"")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("different content");
        assertThat(clientColumn(tenant, "resource_identifier")).isEqualTo("https://a.example");
    }

    @Test
    @DisplayName("two instances applying at once take turns: the lower revision, arriving second, writes nothing")
    void concurrentApplication_takesTurns() throws Exception {
        UUID tenant = seedClient("web");
        try (Connection first = migrator()) {
            SecurityDeclarationWriter.apply(first,
                    declaration(8, tenant, "\"resource_identifier\": \"https://new.example\""), POLICY);
            java.util.concurrent.CompletableFuture<Void> second = java.util.concurrent.CompletableFuture.runAsync(() -> {
                try {
                    applyDeclaration(declaration(7, tenant, "\"resource_identifier\": \"https://old.example\""));
                } catch (SQLException e) {
                    throw new IllegalStateException(e);
                }
            });
            Thread.sleep(500);
            assertThat(second).as("the second instance waits for the first").isNotDone();
            first.commit();
            second.get(30, java.util.concurrent.TimeUnit.SECONDS);
        }
        assertThat(clientColumn(tenant, "resource_identifier")).isEqualTo("https://new.example");
    }

    @Test
    @DisplayName("a refused value writes nothing, not even the columns before it")
    void refusedValue_writesNothing() throws SQLException {
        UUID tenant = seedClient("web");
        SecurityDeclaration refused = SecurityDeclaration.parse("{\"revision\": 9, \"clients\": ["
                + "{\"tenant\": \"" + tenant + "\", \"client_id\": \"web\", \"resource_identifier\": \"https://ok.example\"},"
                + "{\"tenant\": \"" + tenant + "\", \"client_id\": \"other\", \"user_audiences\": [\"relative\"]}]}",
                Optional.empty());
        assertThatThrownBy(() -> applyDeclaration(refused)).isInstanceOf(IllegalStateException.class);
        assertThat(clientColumn(tenant, "resource_identifier")).isNull();
    }

    @Test
    @DisplayName("a declared tenant that is not registered is registered at its profile, and recorded")
    void writer_registersATenant() throws SQLException {
        UUID tenant = UUID.randomUUID();
        applyDeclaration(SecurityDeclaration.parse("{\"revision\": 1, \"tenants\": [{\"tenant\": \"" + tenant
                + "\", \"profile\": \"standard\"}]}", Optional.empty()));
        try (Connection migrator = migrator()) {
            assertThat(scalar(migrator, "SELECT profile FROM tenant WHERE tenant_id = ?", tenant)).isEqualTo("standard");
        }
        assertThat(history(tenant)).containsExactly("-.profile: ~ -> standard by iam_migrator");
    }

    @Test
    @DisplayName("the writer's mode refusals hold against the stored client: none is refused for a public client")
    void writer_refusesNoneForAPublicClient() throws SQLException {
        UUID tenant = UUID.randomUUID();
        try (Connection migrator = migrator()) {
            execute(migrator, "INSERT INTO tenant (tenant_id) VALUES (?)", tenant);
            bind(migrator, tenant);
            execute(migrator, "INSERT INTO oauth_client (id, tenant_id, baseline_id, client_key, client_type,"
                    + " allowed_grants, created_at, sender_constraint)"
                    + " VALUES (gen_random_uuid(), ?, ?, 'web', 'PUBLIC', 'authorization_code', now(), 'dpop')",
                    tenant, BASELINE);
            migrator.commit();
        }
        assertThatThrownBy(() -> applyDeclaration(declaration(1, tenant, "\"sender_constraint\": \"none\"")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("public client");
    }

    @Test
    @DisplayName("the stored mode is what SenderConstraint names")
    void writtenModeParses() throws SQLException {
        UUID tenant = seedClient("web");
        applyDeclaration(declaration(1, tenant, "\"sender_constraint\": \"mtls\""));
        assertThat(SenderConstraint.fromWireName(clientColumn(tenant, "sender_constraint")))
                .isEqualTo(SenderConstraint.MTLS);
    }

    // ------------------------------------------------------------------ creating a client

    private static final String WORKLOAD_ISSUER = "https://workloads.example";

    /** Registers a tenant and nothing else, as the migration role. */
    private UUID registeredTenant() throws SQLException {
        UUID tenant = UUID.randomUUID();
        try (Connection migrator = migrator()) {
            execute(migrator, "INSERT INTO tenant (tenant_id) VALUES (?)", tenant);
            migrator.commit();
        }
        return tenant;
    }

    /** A gateway that authenticates by its platform's workload identity, for client_credentials. */
    private static String gateway(UUID tenant, String subject) {
        return "{\"tenant\": \"" + tenant + "\", \"client_id\": \"gateway\", \"sender_constraint\": \"dpop\","
                + " \"auth_method\": \"workload_identity\", \"grants\": [\"client_credentials\"],"
                + " \"scopes\": [\"orders.read\", \"orders.write\"], \"audiences\": [\"https://orders.example\"],"
                + " \"assertion_issuer\": \"" + WORKLOAD_ISSUER + "\", \"assertion_subject\": \"" + subject + "\"}";
    }

    private static SecurityDeclaration clients(long revision, String... entries) {
        return SecurityDeclaration.parse("{\"revision\": " + revision + ", \"clients\": ["
                + String.join(", ", entries) + "]}", Optional.empty());
    }

    private String gatewayColumn(UUID tenant, String column) throws SQLException {
        try (Connection migrator = migrator()) {
            bind(migrator, tenant);
            return scalar(migrator, "SELECT " + column + "::text FROM oauth_client WHERE client_key = 'gateway'");
        }
    }

    /** The history rows of a tenant's clients, without the registration of the tenant itself. */
    private List<String> clientHistory(UUID tenant) throws SQLException {
        return history(tenant).stream().filter(row -> !row.startsWith("-.")).toList();
    }

    private static RealmKey realm(UUID tenant) {
        return new RealmKey(new TenantId(tenant), new BaselineId(BASELINE));
    }

    @Inject
    ClientRepositoryPort clientRepository;

    @Inject
    ClientKeySourcePort keySource;

    @Test
    @DisplayName("a declared client that does not exist is created in its realm, with no secret, and its creation is recorded")
    void creation_createsTheClientAndRecordsIt() throws SQLException {
        UUID tenant = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        applyDeclaration(clients(1, gateway(tenant, subject)));

        assertThat(gatewayColumn(tenant, "client_type")).isEqualTo("CONFIDENTIAL");
        assertThat(gatewayColumn(tenant, "auth_method")).isEqualTo("WORKLOAD_IDENTITY");
        assertThat(gatewayColumn(tenant, "allowed_grants")).isEqualTo("client_credentials");
        assertThat(gatewayColumn(tenant, "allowed_scopes")).isEqualTo("orders.read orders.write");
        assertThat(gatewayColumn(tenant, "audiences")).isEqualTo("https://orders.example");
        assertThat(gatewayColumn(tenant, "assertion_issuer")).isEqualTo(WORKLOAD_ISSUER);
        assertThat(gatewayColumn(tenant, "assertion_subject")).isEqualTo(subject);
        assertThat(gatewayColumn(tenant, "sender_constraint")).isEqualTo("dpop");
        assertThat(gatewayColumn(tenant, "baseline_id")).isEqualTo(BASELINE.toString());
        assertThat(gatewayColumn(tenant, "secret_hash")).isNull();
        assertThat(gatewayColumn(tenant, "jwks")).isNull();
        assertThat(gatewayColumn(UUID.randomUUID(), "client_key")).as("invisible from another tenant").isNull();
        assertThat(history(tenant)).contains("gateway.sender_constraint: ~ -> dpop by iam_migrator");
    }

    @Test
    @DisplayName("a creation records every registration value the declaration wrote, and never a secret")
    void creation_recordsItsRegistration() throws SQLException {
        UUID tenant = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        applyDeclaration(clients(1, gateway(tenant, subject)));

        assertThat(clientHistory(tenant)).contains(
                "gateway.client_type: ~ -> CONFIDENTIAL by iam_migrator",
                "gateway.auth_method: ~ -> WORKLOAD_IDENTITY by iam_migrator",
                "gateway.allowed_grants: ~ -> client_credentials by iam_migrator",
                "gateway.allowed_scopes: ~ -> orders.read orders.write by iam_migrator",
                "gateway.audiences: ~ -> https://orders.example by iam_migrator",
                "gateway.assertion_issuer: ~ -> " + WORKLOAD_ISSUER + " by iam_migrator",
                "gateway.assertion_subject: ~ -> " + subject + " by iam_migrator");
        assertThat(clientHistory(tenant)).noneMatch(row -> row.contains("secret"));
    }

    @Test
    @DisplayName("a created workload-identity client reads back through the registry as a keyless client_credentials client")
    void creation_readsBackAsAKeylessClient() throws SQLException {
        UUID tenant = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        applyDeclaration(clients(1, gateway(tenant, subject)));

        Client client = clientRepository.findByClientId(realm(tenant), "gateway").await().atMost(Duration.ofSeconds(30));
        assertThat(client).isInstanceOfSatisfying(ConfidentialClient.class, confidential -> {
            assertThat(confidential.authMethod()).isEqualTo(ClientAuthMethod.WORKLOAD_IDENTITY);
            assertThat(confidential.allowedGrants()).hasOnlyElementsOfType(ClientCredentials.class).hasSize(1);
            assertThat(confidential.allowedScopes()).containsExactly("orders.read", "orders.write");
            assertThat(confidential.audiences()).containsExactly("https://orders.example");
            assertThat(confidential.senderConstraint()).isEqualTo(SenderConstraint.DPOP);
        });
        assertThat(keySource.trustFor(realm(tenant), client.id()).await().atMost(Duration.ofSeconds(30)))
                .isEqualTo(ClientKeySourcePort.AssertionTrust.ofIssuer(WORKLOAD_ISSUER, subject));
    }

    @Test
    @DisplayName("a created private_key_jwt client holds its declared public key set")
    void creation_keyedClientHoldsItsKeySet() throws SQLException {
        UUID tenant = registeredTenant();
        applyDeclaration(clients(1, "{\"tenant\": \"" + tenant + "\", \"client_id\": \"gateway\","
                + " \"sender_constraint\": \"dpop\", \"auth_method\": \"private_key_jwt\","
                + " \"grants\": [\"client_credentials\"], \"jwks\": {\"keys\": [{\"kty\": \"OKP\", \"crv\": \"Ed25519\","
                + " \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}}"));
        assertThat(gatewayColumn(tenant, "auth_method")).isEqualTo("PRIVATE_KEY_JWT");
        assertThat(gatewayColumn(tenant, "jwks")).contains("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        assertThat(gatewayColumn(tenant, "assertion_issuer")).isNull();
    }

    @Test
    @DisplayName("re-applying the same revision writes nothing, and a lower revision writes nothing")
    void creation_reappliedOrLowerRevision_writesNothing() throws SQLException {
        UUID tenant = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        applyDeclaration(clients(5, gateway(tenant, subject)));
        List<String> recorded = history(tenant);
        String id = gatewayColumn(tenant, "id");

        applyDeclaration(clients(5, gateway(tenant, subject)));
        assertThat(history(tenant)).as("the same revision again records nothing").isEqualTo(recorded);
        assertThat(gatewayColumn(tenant, "id")).as("the client is not re-created").isEqualTo(id);

        UUID other = registeredTenant();
        applyDeclaration(clients(4, gateway(other, "lower-" + UUID.randomUUID())));
        assertThat(gatewayColumn(other, "id")).as("a lower revision creates nothing").isNull();
        assertThat(clientHistory(other)).isEmpty();
    }

    @Test
    @DisplayName("a refused value fails startup and nothing is created, not even the clients before it")
    void creation_refusedValue_createsNothing() throws SQLException {
        UUID tenant = registeredTenant();
        SecurityDeclaration refused = clients(1, gateway(tenant, "gateway-" + UUID.randomUUID()),
                "{\"tenant\": \"" + tenant + "\", \"client_id\": \"bad\", \"sender_constraint\": \"dpop\","
                        + " \"auth_method\": \"workload_identity\", \"grants\": [\"client_credentials\"],"
                        + " \"scopes\": [\"two words\"], \"assertion_issuer\": \"" + WORKLOAD_ISSUER + "\","
                        + " \"assertion_subject\": \"bad-" + UUID.randomUUID() + "\"}");
        assertThatThrownBy(() -> applyDeclaration(refused)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("scope token");
        assertThat(gatewayColumn(tenant, "id")).isNull();
        assertThat(clientHistory(tenant)).isEmpty();
    }

    @Test
    @DisplayName("a client is not created in a tenant that is not registered")
    void creation_inAnUnregisteredTenant_isRefused() {
        UUID tenant = UUID.randomUUID();
        assertThatThrownBy(() -> applyDeclaration(clients(1, gateway(tenant, "gateway-" + UUID.randomUUID()))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("not registered");
    }

    @Test
    @DisplayName("a workload identity registered in another tenant fails startup, and nothing is created")
    void creation_duplicateWorkloadIdentity_isRefused() throws SQLException {
        UUID first = registeredTenant();
        UUID second = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        applyDeclaration(clients(1, gateway(first, subject)));
        assertThatThrownBy(() -> applyDeclaration(clients(2, gateway(first, subject).replace(first.toString(),
                second.toString())))).isInstanceOf(IllegalStateException.class)
                .hasStackTraceContaining("uq_oauth_client_workload_identity");
        assertThat(gatewayColumn(second, "id")).isNull();
    }

    @Test
    @DisplayName("a client that exists is not replaced: a differing registration fails startup and changes nothing")
    void creation_existingClientIsNeverReplaced() throws SQLException {
        UUID tenant = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        applyDeclaration(clients(1, gateway(tenant, subject)));
        assertThatThrownBy(() -> applyDeclaration(clients(2, gateway(tenant, subject)
                .replace("[\"orders.read\", \"orders.write\"]", "[\"orders.admin\"]"))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("never replaced");
        assertThat(gatewayColumn(tenant, "allowed_scopes")).isEqualTo("orders.read orders.write");
    }

    // ------------------------------------------------------------------ the Flyway callback

    @Test
    @DisplayName("the migration's own afterMigrate callback applies the declaration, and a refused one fails the run")
    void flywayCallback_appliesTheDeclaration() throws SQLException {
        String database = "declaration_" + UUID.randomUUID().toString().replace("-", "");
        try (Connection admin = DriverManager.getConnection(jdbcUrl, "iam", "iam");
                Statement ddl = admin.createStatement()) {
            ddl.execute("CREATE DATABASE " + database);
        }
        String url = jdbcUrl.replace("/iam_test", "/" + database);
        try (Connection admin = DriverManager.getConnection(url, "iam", "iam");
                Statement grant = admin.createStatement()) {
            grant.execute("GRANT CREATE, USAGE ON SCHEMA public TO iam_migrator");
        }
        Flyway.configure().dataSource(url, "iam_migrator", "iam_migrator")
                .locations("classpath:db/migration").load().migrate();
        UUID tenant = UUID.randomUUID();
        try (Connection migrator = DriverManager.getConnection(url, "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            execute(migrator, "INSERT INTO tenant (tenant_id) VALUES (?)", tenant);
            bind(migrator, tenant);
            execute(migrator, "INSERT INTO oauth_client (id, tenant_id, baseline_id, client_key, client_type,"
                    + " auth_method, allowed_grants, created_at, sender_constraint)"
                    + " VALUES (gen_random_uuid(), ?, ?, 'web', 'CONFIDENTIAL', 'CLIENT_SECRET_BASIC',"
                    + " 'authorization_code', now(), 'dpop')", tenant, BASELINE);
            migrator.commit();
        }

        migrateWith(url, declaration(2, tenant, "\"resource_identifier\": \"https://me.example\""));

        try (Connection migrator = DriverManager.getConnection(url, "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            bind(migrator, tenant);
            assertThat(scalar(migrator, "SELECT resource_identifier FROM oauth_client WHERE client_key = 'web'"))
                    .isEqualTo("https://me.example");
            assertThat(scalar(migrator, "SELECT revision::text FROM security_declaration_state")).isEqualTo("2");
        }
        assertThatThrownBy(() -> migrateWith(url, declaration(3, tenant, "\"sender_constraint\": \"mtls\"")
                )).as("mtls is refused where no certificate is believed")
                .hasMessageContaining("mtls");
    }

    private static void migrateWith(String url, SecurityDeclaration declaration) {
        Policy noCertificates = new Policy(SecurityProfile.STANDARD, false, false, "https://issuer.example");
        Flyway.configure().dataSource(url, "iam_migrator", "iam_migrator")
                .locations("classpath:db/migration")
                .callbacks(new TenantRegistration.RegisterAfterMigrate(
                        Set.of(), Optional.of(declaration), noCertificates))
                .load().migrate();
    }

    // ------------------------------------------------------------------ a realm's scope catalogue

    @Inject
    dev.tessera.iam.application.port.out.TenantRegistryPort tenantRegistry;

    private static SecurityDeclaration catalogue(long revision, UUID tenant, String scopes, String... clientEntries) {
        return SecurityDeclaration.parse("{\"revision\": " + revision + ", \"tenants\": [{\"tenant\": \"" + tenant
                + "\", \"profile\": \"standard\", \"scopes\": " + scopes + "}], \"clients\": ["
                + String.join(", ", clientEntries) + "]}", Optional.empty());
    }

    private String tenantScopes(UUID tenant) throws SQLException {
        try (Connection migrator = migrator()) {
            return scalar(migrator, "SELECT scopes FROM tenant WHERE tenant_id = ?", tenant);
        }
    }

    private dev.tessera.iam.domain.tenancy.ScopeCatalogue registryCatalogue(UUID tenant) {
        return tenantRegistry.find(new TenantId(tenant)).await().atMost(Duration.ofSeconds(30))
                .orElseThrow().scopes();
    }

    @Test
    @DisplayName("a declared catalogue is stored, recorded in the history and read back by the tenant registry")
    void catalogue_isStoredRecordedAndRead() throws SQLException {
        UUID tenant = registeredTenant();
        applyDeclaration(catalogue(1, tenant, "[\"openid\", \"orders.read\"]"));

        assertThat(tenantScopes(tenant)).isEqualTo("openid orders.read");
        assertThat(history(tenant)).contains("-.scopes: ~ -> openid orders.read by iam_migrator");
        assertThat(registryCatalogue(tenant).published()).containsExactly("openid", "orders.read");
    }

    @Test
    @DisplayName("one realm's catalogue leaves another realm's as it was")
    void catalogue_isPerRealm() throws SQLException {
        UUID narrowed = registeredTenant();
        UUID other = registeredTenant();
        applyDeclaration(catalogue(1, narrowed, "[\"openid\"]"));

        assertThat(tenantScopes(other)).isNull();
        assertThat(registryCatalogue(other)).isEqualTo(dev.tessera.iam.domain.tenancy.ScopeCatalogue.NOT_DECLARED);
        assertThat(history(other)).noneMatch(row -> row.contains("scopes"));
    }

    @Test
    @DisplayName("the same revision again writes nothing; a lower one writes nothing; null clears it, recorded")
    void catalogue_revisionRule() throws SQLException {
        UUID tenant = registeredTenant();
        applyDeclaration(catalogue(4, tenant, "[\"openid\", \"orders.read\"]"));
        List<String> recorded = history(tenant);

        applyDeclaration(catalogue(4, tenant, "[\"openid\", \"orders.read\"]"));
        applyDeclaration(catalogue(3, tenant, "[\"openid\"]"));
        assertThat(history(tenant)).isEqualTo(recorded);
        assertThat(tenantScopes(tenant)).isEqualTo("openid orders.read");

        applyDeclaration(catalogue(5, tenant, "null"));
        assertThat(tenantScopes(tenant)).isNull();
        assertThat(history(tenant)).contains("-.scopes: openid orders.read -> ~ by iam_migrator");
    }

    @Test
    @DisplayName("a catalogue without openid, or with a value that is not a scope token, fails startup and writes nothing")
    void catalogue_refusedValue_writesNothing() throws SQLException {
        UUID tenant = registeredTenant();
        assertThatThrownBy(() -> applyDeclaration(catalogue(1, tenant, "[\"orders.read\"]")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("openid");
        assertThatThrownBy(() -> applyDeclaration(catalogue(1, tenant, "[\"openid\", \"two words\"]")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("RFC 6749");
        assertThat(tenantScopes(tenant)).isNull();
    }

    @Test
    @DisplayName("a catalogue that would orphan a scope a client of the realm holds fails startup")
    void catalogue_neverOrphansAClientScope() throws SQLException {
        UUID tenant = registeredTenant();
        try (Connection migrator = migrator()) {
            bind(migrator, tenant);
            execute(migrator, "INSERT INTO oauth_client (id, tenant_id, baseline_id, client_key, client_type,"
                    + " allowed_grants, created_at, sender_constraint, user_scopes)"
                    + " VALUES (gen_random_uuid(), ?, ?, 'web', 'PUBLIC', 'authorization_code', now(), 'dpop', 'profile')",
                    tenant, UUID.randomUUID());
            migrator.commit();
        }
        assertThatThrownBy(() -> applyDeclaration(catalogue(1, tenant, "[\"openid\", \"email\"]")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("leaves out profile").hasMessageContaining("client web");
        assertThat(tenantScopes(tenant)).isNull();

        applyDeclaration(catalogue(2, tenant, "[\"openid\", \"profile\"]"));
        assertThat(tenantScopes(tenant)).isEqualTo("openid profile");
    }

    @Test
    @DisplayName("a client created outside its realm's catalogue fails startup; inside it, it is created")
    void catalogue_boundsACreatedClient() throws SQLException {
        UUID tenant = registeredTenant();
        String subject = "gateway-" + UUID.randomUUID();
        assertThatThrownBy(() -> applyDeclaration(catalogue(1, tenant, "[\"openid\", \"orders.read\"]",
                gateway(tenant, subject))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("scopes holds orders.write");
        assertThat(gatewayColumn(tenant, "client_key")).isNull();
        assertThat(tenantScopes(tenant)).isNull();

        applyDeclaration(catalogue(2, tenant, "[\"openid\", \"orders.read\", \"orders.write\"]",
                gateway(tenant, subject)));
        assertThat(gatewayColumn(tenant, "allowed_scopes")).isEqualTo("orders.read orders.write");
    }

    @ParameterizedTest
    @ValueSource(strings = {"orders.read", "openid  orders.read", "openid two\u00a0words", "", " openid"})
    @DisplayName("the registry refuses a catalogue that bypasses the declaration's checks")
    void catalogue_constraintHoldsUnderRawSql(String scopes) throws SQLException {
        UUID tenant = registeredTenant();
        try (Connection migrator = migrator()) {
            assertThatThrownBy(() -> execute(migrator, "UPDATE tenant SET scopes = ? WHERE tenant_id = ?", scopes, tenant))
                    .isInstanceOf(SQLException.class).hasMessageContaining("ck_tenant_scopes");
        }
    }

    @Test
    @DisplayName("the registry accepts a catalogue of scope tokens holding openid")
    void catalogue_constraintAcceptsScopeTokens() throws SQLException {
        UUID tenant = registeredTenant();
        try (Connection migrator = migrator()) {
            execute(migrator, "UPDATE tenant SET scopes = ? WHERE tenant_id = ?",
                    "openid orders:read#1 a!b ]x[ ~", tenant);
            migrator.commit();
        }
        assertThat(tenantScopes(tenant)).isEqualTo("openid orders:read#1 a!b ]x[ ~");
        assertThat(history(tenant)).contains("-.scopes: ~ -> openid orders:read#1 a!b ]x[ ~ by iam_migrator");
    }

    @Test
    @DisplayName("the application role cannot write a realm's catalogue")
    void catalogue_appRoleCannotWrite() throws SQLException {
        UUID tenant = registeredTenant();
        try (Connection app = app()) {
            assertThatThrownBy(() -> execute(app, "UPDATE tenant SET scopes = 'openid' WHERE tenant_id = ?", tenant))
                    .isInstanceOf(SQLException.class).hasMessageContaining("permission denied");
        }
    }
}
