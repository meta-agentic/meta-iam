package dev.tessera.iam.application;

import dev.tessera.iam.application.port.out.TenantRegistryPort;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.RegisteredTenant;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import io.smallrye.mutiny.Uni;

/**
 * The scopes offered in a realm (ADR-IAM-010, "A realm's scope catalogue"): the installation's set,
 * narrowed by the realm's catalogue from the tenant registry. The client's registration narrows it
 * once more where a client is known, so a requested scope must lie in instance ∩ tenant ∩ client.
 * This is the one place that composes the first two levels.
 *
 * <p>A tenant missing from the registry gets the installation's set: such a tenant is issued no
 * token anyway ({@link TenantAdmission}), and refusing its request here as {@code invalid_scope}
 * would name the wrong reason. An unreadable registry fails the {@code Uni}, never a default.
 */
public final class RealmScopes {

    private final TenantRegistryPort registry;
    private final ScopeCatalogue offered;

    /**
     * @param registry the tenant registry (never {@code null})
     * @param offered  the installation's set ({@code iam.oidc.scopes-offered}),
     *                 {@link ScopeCatalogue#NOT_DECLARED} when it is not configured (never {@code null})
     */
    public RealmScopes(TenantRegistryPort registry, ScopeCatalogue offered) {
        if (registry == null || offered == null) {
            throw new IllegalArgumentException("registry and offered must not be null");
        }
        this.registry = registry;
        this.offered = offered;
    }

    /** With no installation set configured: the realm's catalogue alone bounds a request. */
    public RealmScopes(TenantRegistryPort registry) {
        this(registry, ScopeCatalogue.NOT_DECLARED);
    }

    /** The installation's set, which every realm's narrows. */
    public ScopeCatalogue offered() {
        return offered;
    }

    /**
     * @param tenant a registered tenant (never {@code null})
     * @return the installation's set narrowed by the tenant's catalogue
     */
    public ScopeCatalogue effective(RegisteredTenant tenant) {
        if (tenant == null) {
            throw new IllegalArgumentException("tenant must not be null");
        }
        return offered.narrowedBy(tenant.scopes());
    }

    /**
     * @param realm the realm (never {@code null})
     * @return the scopes offered in it: the installation's set narrowed by its tenant's catalogue, or
     *         the installation's set when the tenant is not registered
     */
    public Uni<ScopeCatalogue> of(RealmKey realm) {
        if (realm == null) {
            throw new IllegalArgumentException("realm must not be null");
        }
        return registry.find(realm.tenant()).map(found -> found.map(this::effective).orElse(offered));
    }
}
