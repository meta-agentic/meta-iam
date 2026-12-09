// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * V20 (ADR-IAM-009 D1 and D4) over a database that already holds clients of two tenants: every
 * existing client gets {@code mtls} if it authenticates by mTLS and {@code dpop} otherwise, whatever
 * its tenant; the column is required with no default; and the {@code CHECK}s refuse a mode the
 * client may not hold, even from raw SQL. Row-level security stays forced.
 */
@QuarkusTest
@QuarkusTestResource(PostgresIamTestResource.class)
@DisplayName("V20 — a client's sender constraint over existing rows of two tenants")
class SenderConstraintMigrationIT {

    private static final String ZERO = "00000000-0000-0000-0000-000000000000";
    private static final UUID TENANT_A = UUID.randomUUID();
    private static final UUID TENANT_B = UUID.randomUUID();

    /** The migrated database, created once for the class. */
    private static String migratedUrl;

    @ConfigProperty(name = "quarkus.datasource.jdbc.url")
    String jdbcUrl;

    /** Each existing client, by tenant and key, and the mode V20 must give it. */
    private static final Map<String, String> EXPECTED = new LinkedHashMap<>();

    static {
        EXPECTED.put(TENANT_A + "/spa", "dpop");
        EXPECTED.put(TENANT_A + "/web", "dpop");
        EXPECTED.put(TENANT_A + "/edge", "mtls");
        EXPECTED.put(TENANT_A + "/keyed", "dpop");
        EXPECTED.put(TENANT_A + "/workload", "dpop");
        EXPECTED.put(TENANT_B + "/edge", "mtls");
        EXPECTED.put(TENANT_B + "/spa", "dpop");
    }

    @Test
    @DisplayName("existing clients of every tenant get mtls if they authenticate by mTLS, dpop otherwise")
    void existingClients_getTheirMode() throws SQLException {
        Map<String, String> found = new LinkedHashMap<>();
        try (Connection migrator = DriverManager.getConnection(migrated(), "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            for (UUID tenant : new UUID[] {TENANT_A, TENANT_B}) {
                bind(migrator, tenant);
                try (Statement read = migrator.createStatement();
                        ResultSet rows = read.executeQuery("SELECT client_key, sender_constraint FROM oauth_client")) {
                    while (rows.next()) {
                        found.put(tenant + "/" + rows.getString(1), rows.getString(2));
                    }
                }
            }
            migrator.rollback();
        }
        assertThat(found).isEqualTo(EXPECTED);
    }

    @Test
    @DisplayName("the column is required and has no default")
    void column_isRequired_withoutDefault() throws SQLException {
        try (Connection migrator = DriverManager.getConnection(migrated(), "iam_migrator", "iam_migrator");
                Statement check = migrator.createStatement();
                ResultSet column = check.executeQuery("SELECT is_nullable, column_default FROM information_schema.columns"
                        + " WHERE table_name = 'oauth_client' AND column_name = 'sender_constraint'")) {
            assertThat(column.next()).as("sender_constraint exists").isTrue();
            assertThat(column.getString(1)).isEqualTo("NO");
            assertThat(column.getString(2)).isNull();
        }
    }

    @Test
    @DisplayName("row-level security stays forced on oauth_client")
    void rowLevelSecurity_staysForced() throws SQLException {
        try (Connection migrator = DriverManager.getConnection(migrated(), "iam_migrator", "iam_migrator");
                Statement check = migrator.createStatement();
                ResultSet forced = check.executeQuery(
                        "SELECT relforcerowsecurity FROM pg_class WHERE relname = 'oauth_client'")) {
            forced.next();
            assertThat(forced.getBoolean(1)).isTrue();
        }
    }

    record Write(String clientKey, String mode, boolean accepted) {

        @Override
        public String toString() {
            return clientKey + " set to " + mode + (accepted ? " is stored" : " is refused");
        }
    }

    static Stream<Write> writes() {
        return Stream.of(
                new Write("web", "none", true),
                new Write("web", "mtls", true),
                new Write("keyed", "none", true),
                new Write("workload", "mtls", true),
                new Write("spa", "none", false),
                new Write("spa", "mtls", false),
                new Write("edge", "dpop", false),
                new Write("edge", "none", false),
                new Write("workload", "none", false),
                new Write("web", "bearer", false),
                new Write("web", null, false));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("writes")
    @DisplayName("a raw SQL write of a mode the client may not hold is refused")
    void rawWrite_followsTheRules(Write write) throws SQLException {
        try (Connection migrator = DriverManager.getConnection(migrated(), "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            bind(migrator, TENANT_A);
            try (PreparedStatement update = migrator.prepareStatement(
                    "UPDATE oauth_client SET sender_constraint = ? WHERE client_key = ?")) {
                update.setString(1, write.mode());
                update.setString(2, write.clientKey());
                if (write.accepted()) {
                    assertThat(update.executeUpdate()).isEqualTo(1);
                } else {
                    assertThatThrownBy(update::executeUpdate).isInstanceOf(SQLException.class);
                }
            } finally {
                migrator.rollback();
            }
        }
    }

    private synchronized String migrated() throws SQLException {
        if (migratedUrl != null) {
            return migratedUrl;
        }
        String database = "sender_constraint_" + UUID.randomUUID().toString().replace("-", "");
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
                .locations("classpath:db/migration").target("19").load().migrate();

        try (Connection migrator = DriverManager.getConnection(url, "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            bind(migrator, TENANT_A);
            insert(migrator, TENANT_A, "spa", "PUBLIC", null, "NULL, NULL");
            insert(migrator, TENANT_A, "web", "CONFIDENTIAL", "CLIENT_SECRET_BASIC", "NULL, NULL");
            insert(migrator, TENANT_A, "edge", "CONFIDENTIAL", "MTLS", "NULL, NULL");
            insert(migrator, TENANT_A, "keyed", "CONFIDENTIAL", "PRIVATE_KEY_JWT", "NULL, NULL");
            insert(migrator, TENANT_A, "workload", "CONFIDENTIAL", "WORKLOAD_IDENTITY",
                    "'https://platform.example', 'sa-1'");
            bind(migrator, TENANT_B);
            insert(migrator, TENANT_B, "edge", "CONFIDENTIAL", "MTLS", "NULL, NULL");
            insert(migrator, TENANT_B, "spa", "PUBLIC", null, "NULL, NULL");
            migrator.commit();
        }

        Flyway.configure().dataSource(url, "iam_migrator", "iam_migrator")
                .locations("classpath:db/migration").target("20").load().migrate();
        migratedUrl = url;
        return url;
    }

    private static void insert(Connection migrator, UUID tenant, String key, String type, String authMethod,
            String issuerAndSubject) throws SQLException {
        try (Statement insert = migrator.createStatement()) {
            insert.executeUpdate("INSERT INTO oauth_client (id, tenant_id, baseline_id, client_key, client_type,"
                    + " auth_method, assertion_issuer, assertion_subject, allowed_grants, created_at)"
                    + " VALUES (gen_random_uuid(), '" + tenant + "', '" + ZERO + "', '" + key + "', '" + type + "', "
                    + (authMethod == null ? "NULL" : "'" + authMethod + "'") + ", " + issuerAndSubject
                    + ", 'authorization_code', now())");
        }
    }

    private static void bind(Connection connection, UUID tenant) throws SQLException {
        try (PreparedStatement scope = connection.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
            scope.setString(1, tenant.toString());
            scope.execute();
        }
    }
}
