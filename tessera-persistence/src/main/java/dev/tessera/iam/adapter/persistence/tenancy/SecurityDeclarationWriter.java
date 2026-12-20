package dev.tessera.iam.adapter.persistence.tenancy;

import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Applied;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.HeldScope;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.ClientChange;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.ClientCreation;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Plan;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Policy;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Registered;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.StoredClient;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Store;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.TenantChange;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.jboss.logging.Logger;

/**
 * Applies an operator's {@link SecurityDeclaration} on the administrative connection (ADR-IAM-009
 * D5): it plans against what is stored, then writes only the planned changes and the revision, and
 * logs each event. It is the only writer of a tenant's profile and scope catalogue (V22) and of a client's
 * {@code sender_constraint}, {@code user_audiences}, {@code resource_identifier} and
 * {@code grants_valid_after}, and it creates the declared clients that do not exist (ADR-IAM-009 D5,
 * "Creating a client"); the history of those columns, a creation included, is written by trigger
 * (V21), so it does not depend on this class.
 *
 * <p>It runs inside the migration's transaction (see {@link TenantRegistration}), so a refusal rolls
 * back everything this step wrote. Each client is read and written with its tenant bound, because
 * row-level security is forced on the tables even for their owner.
 */
final class SecurityDeclarationWriter {

    private static final Logger LOG = Logger.getLogger(SecurityDeclarationWriter.class);

    private SecurityDeclarationWriter() {
    }

    /**
     * Plans and applies a declaration.
     *
     * @return what was applied; {@linkplain Plan#appliesNothing() nothing} for a lower revision
     * @throws IllegalStateException if a declared value would be refused, or the database fails
     */
    static Plan apply(Connection connection, SecurityDeclaration declaration, Policy policy) {
        try {
            Plan plan = SecurityDeclarationPlanner.plan(declaration, policy, new JdbcStore(connection));
            plan.events().forEach(event -> {
                if (event.warning()) {
                    LOG.warn(event.message());
                } else {
                    LOG.info(event.message());
                }
            });
            if (plan.appliesNothing()) {
                return plan;
            }
            for (TenantChange change : plan.tenants()) {
                writeTenant(connection, change);
            }
            for (ClientCreation creation : plan.creations()) {
                createClient(connection, creation);
            }
            for (ClientChange change : plan.clients()) {
                writeClient(connection, change);
            }
            writeRevision(connection, plan.revision().getAsLong(), plan.digest());
            return plan;
        } catch (SQLException e) {
            throw new IllegalStateException("security declaration: writing it failed", e);
        }
    }

    private static void writeTenant(Connection connection, TenantChange change) throws SQLException {
        boolean scopes = change.scopes().stated();
        String sql = change.insert()
                ? "INSERT INTO tenant (tenant_id, profile, scopes) VALUES (?, ?, ?)"
                : "UPDATE tenant SET profile = ?" + (scopes ? ", scopes = ?" : "")
                        + ", updated_at = now() WHERE tenant_id = ?";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            int index = 1;
            if (change.insert()) {
                statement.setObject(index++, change.tenant());
                statement.setString(index++, change.profile().wireName());
                statement.setString(index, scopes ? stored(change.scopes().value()) : null);
            } else {
                statement.setString(index++, change.profile().wireName());
                if (scopes) {
                    statement.setString(index++, stored(change.scopes().value()));
                }
                statement.setObject(index, change.tenant());
            }
            statement.executeUpdate();
        }
    }

    /** A catalogue as the registry stores it (V22): its values space-separated, {@code NULL} for none. */
    private static String stored(ScopeCatalogue catalogue) {
        return catalogue.isDeclared() ? String.join(" ", catalogue.published()) : null;
    }

    private static void writeClient(Connection connection, ClientChange change) throws SQLException {
        List<String> assignments = new ArrayList<>();
        List<Object> values = new ArrayList<>();
        if (change.senderConstraint().stated()) {
            assignments.add("sender_constraint = ?");
            values.add(change.senderConstraint().value().wireName());
        }
        if (change.userAudiences().stated()) {
            assignments.add("user_audiences = ?");
            values.add(String.join(" ", change.userAudiences().value()));
        }
        if (change.resourceIdentifier().stated()) {
            assignments.add("resource_identifier = ?");
            values.add(change.resourceIdentifier().value());
        }
        if (change.grantsValidAfter().stated()) {
            assignments.add("grants_valid_after = ?");
            values.add(change.grantsValidAfter().value() == null
                    ? null : Timestamp.from(change.grantsValidAfter().value()));
        }
        bind(connection, change.client().tenant());
        String sql = "UPDATE oauth_client SET " + String.join(", ", assignments)
                + " WHERE tenant_id = ? AND baseline_id = ? AND client_key = ?";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            int index = 1;
            for (Object value : values) {
                statement.setObject(index++, value);
            }
            statement.setObject(index++, change.client().tenant());
            statement.setObject(index++, change.client().baseline());
            statement.setString(index, change.client().clientId());
            statement.executeUpdate();
        }
    }

    /**
     * Inserts a confidential client with no secret. The database's constraints check the shape again
     * (V9, V10, V12, V14, V20), and a workload identity already registered in any tenant is refused by
     * its global unique index, which fails startup like any refusal.
     */
    private static void createClient(Connection connection, ClientCreation creation) throws SQLException {
        bind(connection, creation.client().tenant());
        try (PreparedStatement statement = connection.prepareStatement("INSERT INTO oauth_client (id, tenant_id,"
                + " baseline_id, client_key, client_type, auth_method, allowed_grants, allowed_scopes, audiences,"
                + " jwks, assertion_issuer, assertion_subject, sender_constraint, user_audiences, resource_identifier,"
                + " grants_valid_after, created_at)"
                + " VALUES (?, ?, ?, ?, 'CONFIDENTIAL', ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, now())")) {
            int index = 1;
            statement.setObject(index++, UUID.randomUUID());
            statement.setObject(index++, creation.client().tenant());
            statement.setObject(index++, creation.client().baseline());
            statement.setString(index++, creation.client().clientId());
            statement.setString(index++, creation.authMethod().name());
            statement.setString(index++, String.join(",", creation.grants()));
            statement.setString(index++, spaced(creation.scopes()));
            statement.setString(index++, spaced(creation.audiences()));
            statement.setString(index++, creation.jwks());
            statement.setString(index++, creation.assertionIssuer());
            statement.setString(index++, creation.assertionSubject());
            statement.setString(index++, creation.senderConstraint().wireName());
            statement.setString(index++, String.join(" ", creation.userAudiences()));
            statement.setString(index++, creation.resourceIdentifier());
            statement.setObject(index, creation.grantsValidAfter() == null
                    ? null : Timestamp.from(creation.grantsValidAfter()));
            statement.executeUpdate();
        }
    }

    /** A whitespace-separated list as the registry stores it, {@code NULL} for none. */
    private static String spaced(List<String> values) {
        return values.isEmpty() ? null : String.join(" ", values);
    }

    private static void writeRevision(Connection connection, long revision, String digest) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "UPDATE security_declaration_state SET revision = ?, digest = ?, applied_at = now()"
                        + " WHERE singleton AND revision <= ?")) {
            statement.setLong(1, revision);
            statement.setString(2, digest);
            statement.setLong(3, revision);
            if (statement.executeUpdate() != 1) {
                throw new IllegalStateException("security declaration: the applied revision moved under this step");
            }
        }
    }

    /** Binds the tenant for the rest of the transaction, as the application does for a request. */
    private static void bind(Connection connection, UUID tenant) throws SQLException {
        try (PreparedStatement scope = connection.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
            scope.setString(1, tenant.toString());
            scope.execute();
        }
    }

    /** Reads under the administrative role; the revision row is locked for the length of the step. */
    private static final class JdbcStore implements Store {

        private final Connection connection;

        JdbcStore(Connection connection) {
            this.connection = connection;
        }

        /** Locks the seeded row, so two instances applying a declaration at once take turns. */
        @Override
        public Applied applied() {
            return query("SELECT revision, digest FROM security_declaration_state WHERE singleton FOR UPDATE",
                    List.of(), row -> new Applied(row.getLong(1), row.getString(2)))
                    .orElseThrow(() -> new IllegalStateException(
                            "security declaration: the applied-revision row is missing (V21 seeds it)"));
        }

        @Override
        public Optional<SecurityProfile> profile(UUID tenant) {
            return query("SELECT profile FROM tenant WHERE tenant_id = ?", List.of(tenant),
                    row -> SecurityProfile.fromWireName(row.getString(1)));
        }

        @Override
        public ScopeCatalogue catalogue(UUID tenant) {
            return query("SELECT scopes FROM tenant WHERE tenant_id = ?", List.of(tenant),
                    row -> ScopeCatalogue.fromStored(row.getString(1)))
                    .orElse(ScopeCatalogue.NOT_DECLARED);
        }

        /** Locks the tenant's clients, so none changes its scopes while the catalogue is checked against them. */
        @Override
        public List<HeldScope> heldScopes(UUID tenant) {
            try {
                bind(connection, tenant);
                try (PreparedStatement statement = connection.prepareStatement(
                        "SELECT baseline_id, client_key, allowed_scopes, user_scopes FROM oauth_client"
                                + " WHERE tenant_id = ? ORDER BY baseline_id, client_key FOR UPDATE")) {
                    statement.setObject(1, tenant);
                    List<HeldScope> held = new ArrayList<>();
                    try (ResultSet row = statement.executeQuery()) {
                        while (row.next()) {
                            UUID baseline = row.getObject(1, UUID.class);
                            String clientId = row.getString(2);
                            for (int column = 3; column <= 4; column++) {
                                for (String scope : split(row.getString(column), "\\s+")) {
                                    held.add(new HeldScope(baseline, clientId, scope));
                                }
                            }
                        }
                    }
                    return held;
                }
            } catch (SQLException e) {
                throw new IllegalStateException("security declaration: reading the stored state failed", e);
            }
        }

        @Override
        public Optional<StoredClient> client(UUID tenant, UUID baseline, String clientId) {
            try {
                bind(connection, tenant);
            } catch (SQLException e) {
                throw new IllegalStateException("security declaration: binding the tenant failed", e);
            }
            return query("SELECT client_type, auth_method, sender_constraint, user_audiences, resource_identifier,"
                            + " grants_valid_after, allowed_grants, allowed_scopes, audiences, assertion_issuer,"
                            + " assertion_subject, jwks::text FROM oauth_client"
                            + " WHERE tenant_id = ? AND baseline_id = ? AND client_key = ? FOR UPDATE",
                    List.of(tenant, baseline, clientId), row -> new StoredClient(
                            "PUBLIC".equals(row.getString(1)),
                            row.getString(2) == null ? null : ClientAuthMethod.valueOf(row.getString(2)),
                            SenderConstraint.fromWireName(row.getString(3)),
                            split(row.getString(4), "\\s+"),
                            row.getString(5),
                            row.getTimestamp(6) == null ? null : row.getTimestamp(6).toInstant(),
                            new Registered(
                                    split(row.getString(7), "\\s*,\\s*"),
                                    split(row.getString(8), "\\s+"),
                                    split(row.getString(9), "\\s+"),
                                    row.getString(10),
                                    row.getString(11),
                                    row.getString(12))));
        }

        /** A stored list, empty for {@code NULL} or blank. */
        private static List<String> split(String value, String separator) {
            return value == null || value.isBlank()
                    ? List.of() : Arrays.asList(value.strip().split(separator));
        }

        private <T> Optional<T> query(String sql, List<Object> parameters, RowMapper<T> mapper) {
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    statement.setObject(i + 1, parameters.get(i));
                }
                try (ResultSet row = statement.executeQuery()) {
                    return row.next() ? Optional.ofNullable(mapper.map(row)) : Optional.empty();
                }
            } catch (SQLException e) {
                throw new IllegalStateException("security declaration: reading the stored state failed", e);
            }
        }
    }

    @FunctionalInterface
    private interface RowMapper<T> {
        T map(ResultSet row) throws SQLException;
    }
}
