package dev.tessera.iam.adapter.persistence.tenancy;

import io.quarkus.flyway.FlywayConfigurationCustomizer;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import dev.tessera.iam.adapter.persistence.tenancy.SecurityDeclarationPlanner.Policy;
import dev.tessera.iam.domain.client.SenderBinding;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.flywaydb.core.api.callback.Callback;
import org.flywaydb.core.api.callback.Context;
import org.flywaydb.core.api.callback.Event;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.jboss.logging.Logger;

/**
 * Registers the declared tenants in the tenant registry at startup, as the administrative role
 * (ADR-IAM-009 D5, ADR-IAM-010 D2).
 *
 * <p>The application role cannot write the registry (V16), so this step runs on the connection the
 * schema migration runs on: it is a Flyway {@code afterMigrate} callback, executed after every
 * migration run, on the migration's own connection and role. The application's request path never
 * holds that connection.
 *
 * <p>What it registers: every tenant in {@code iam.tenancy.registered-tenants}, and the deployment's
 * fixed tenant ({@code iam.tenancy.fixed-tenant}) in single-tenant mode, since that deployment serves
 * exactly that tenant. A new tenant is registered at the {@code standard} profile and active. A tenant
 * already registered is left as it is by this part: it never changes a profile or a status. A value
 * that is not a UUID fails startup, so a typo never leaves a tenant silently unregistered.
 *
 * <p>The same step applies the operator's security declaration, when {@code iam.security.declaration-file}
 * names one (ADR-IAM-009 D5, {@link SecurityDeclaration}): the only writer of a tenant's profile
 * after registration and of a client's {@code sender_constraint}, {@code user_audiences},
 * {@code resource_identifier} and {@code grants_valid_after}, and it creates a declared client that
 * does not exist when its entry states a registration. It runs after the registration above, so a
 * tenant listed there can be declared, and given clients, in the same start, and there is no network
 * endpoint for it. A refused value fails startup.
 */
@ApplicationScoped
public class TenantRegistration implements FlywayConfigurationCustomizer {

    private static final Logger LOG = Logger.getLogger(TenantRegistration.class);

    static final String INSERT_IF_ABSENT =
            "INSERT INTO tenant (tenant_id) VALUES (?) ON CONFLICT (tenant_id) DO NOTHING";

    @Inject
    @ConfigProperty(name = "iam.tenancy.registered-tenants")
    Optional<List<String>> registeredTenants;

    @Inject
    @ConfigProperty(name = "iam.tenancy.fixed-tenant")
    Optional<String> fixedTenant;

    @Inject
    @ConfigProperty(name = "iam.security.declaration-file")
    Optional<String> declarationFile;

    @Inject
    @ConfigProperty(name = "iam.security.minimum-profile", defaultValue = "standard")
    String minimumProfile;

    @Inject
    @ConfigProperty(name = "iam.security.allow-unbound-clients", defaultValue = "false")
    boolean allowUnboundClients;

    @Inject
    @ConfigProperty(name = "iam.client-certificate.trust-header", defaultValue = "false")
    boolean trustCertificateHeader;

    @Inject
    @ConfigProperty(name = "iam.security.declaration-max-bytes", defaultValue = "1048576")
    long declarationMaxBytes;

    @Inject
    @ConfigProperty(name = "iam.oidc.issuer")
    Optional<String> issuer;

    /** The installation's scope set, which a declared realm catalogue and a created client only narrow. */
    @Inject
    @ConfigProperty(name = "iam.oidc.scopes-offered")
    Optional<List<String>> scopesOffered;

    @Override
    public void customize(FluentConfiguration configuration) {
        Set<UUID> declared = declaredTenants(registeredTenants, fixedTenant);
        Optional<SecurityDeclaration> declaration = readDeclaration(declarationFile, fixedTenant, declarationMaxBytes);
        Policy policy = new Policy(parseMinimum(minimumProfile), allowUnboundClients,
                SenderBinding.certificatesBelieved(trustCertificateHeader, fixed(fixedTenant).isPresent()), issuer.map(String::trim).orElse(""),
                scopesOffered(scopesOffered));
        List<Callback> callbacks = new ArrayList<>(List.of(configuration.getCallbacks()));
        callbacks.add(new RegisterAfterMigrate(declared, declaration, policy));
        configuration.callbacks(callbacks.toArray(Callback[]::new));
    }

    /**
     * The installation's scope set: none when unset.
     *
     * @throws IllegalStateException if a value is not an RFC 6749 scope token or the set lacks openid
     */
    static ScopeCatalogue scopesOffered(Optional<List<String>> configured) {
        if (configured.isEmpty()) {
            return ScopeCatalogue.NOT_DECLARED;
        }
        try {
            return ScopeCatalogue.declared(configured.get());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("iam.oidc.scopes-offered is refused: " + e.getMessage(), e);
        }
    }

    /**
     * The tenants to register: the declared list and the fixed tenant, each parsed as a UUID.
     *
     * @throws IllegalStateException if a value is not a UUID
     */
    static Set<UUID> declaredTenants(Optional<List<String>> registered, Optional<String> fixed) {
        Set<UUID> tenants = new LinkedHashSet<>();
        registered.orElse(List.of()).stream()
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .forEach(value -> tenants.add(parse(value, "iam.tenancy.registered-tenants")));
        fixed.map(String::trim)
                .filter(value -> !value.isEmpty())
                .ifPresent(value -> tenants.add(parse(value, "iam.tenancy.fixed-tenant")));
        return tenants;
    }

    private static Optional<UUID> fixed(Optional<String> fixedTenant) {
        return fixedTenant.map(String::trim).filter(value -> !value.isEmpty())
                .map(value -> parse(value, "iam.tenancy.fixed-tenant"));
    }

    private static SecurityProfile parseMinimum(String value) {
        try {
            return SecurityProfile.fromWireName(value.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("iam.security.minimum-profile must be a known profile, got: " + value, e);
        }
    }

    /**
     * Reads and parses the declaration file at startup, before anything runs, so a malformed one
     * fails startup whatever the database holds.
     *
     * @throws IllegalStateException if the file cannot be read or is malformed
     */
    static Optional<SecurityDeclaration> readDeclaration(
            Optional<String> file, Optional<String> fixedTenant, long maxBytes) {
        return file.map(String::trim).filter(path -> !path.isEmpty()).map(path -> {
            try {
                if (Files.size(Path.of(path)) > maxBytes) {
                    throw new IllegalStateException("security declaration: " + path + " is larger than "
                            + maxBytes + " bytes (iam.security.declaration-max-bytes)");
                }
                return SecurityDeclaration.parse(Files.readString(Path.of(path)), fixed(fixedTenant));
            } catch (IOException e) {
                throw new IllegalStateException("security declaration: cannot read " + path, e);
            }
        });
    }

    private static UUID parse(String value, String property) {
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(property + " holds a value that is not a tenant UUID", e);
        }
    }

    /** Registers the declared tenants and applies the security declaration, after every migration run. */
    static final class RegisterAfterMigrate implements Callback {

        private final Set<UUID> tenants;
        private final Optional<SecurityDeclaration> declaration;
        private final Policy policy;

        RegisterAfterMigrate(Set<UUID> tenants, Optional<SecurityDeclaration> declaration, Policy policy) {
            this.tenants = Set.copyOf(tenants);
            this.declaration = declaration;
            this.policy = policy;
        }

        @Override
        public boolean supports(Event event, Context context) {
            return event == Event.AFTER_MIGRATE && (!tenants.isEmpty() || declaration.isPresent());
        }

        @Override
        public boolean canHandleInTransaction(Event event, Context context) {
            return true;
        }

        @Override
        public void handle(Event event, Context context) {
            register(context.getConnection(), tenants);
            declaration.ifPresent(declared ->
                    SecurityDeclarationWriter.apply(context.getConnection(), declared, policy));
        }

        @Override
        public String getCallbackName() {
            return "tessera-tenant-registration";
        }
    }

    /** Registers each tenant not registered yet; returns how many rows were added. */
    static int register(Connection connection, Set<UUID> tenants) {
        int added = 0;
        try (PreparedStatement insert = connection.prepareStatement(INSERT_IF_ABSENT)) {
            for (UUID tenant : tenants) {
                insert.setObject(1, tenant);
                int rows = insert.executeUpdate();
                if (rows > 0) {
                    LOG.infof("tenant registry: registered tenant %s at the standard profile", tenant);
                }
                added += rows;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("tenant registry: registering the declared tenants failed", e);
        }
        return added;
    }
}
