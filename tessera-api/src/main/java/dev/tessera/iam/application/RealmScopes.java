package dev.tessera.iam.application;

import dev.tessera.iam.application.port.out.TenantRegistryPort;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.RegisteredTenant;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import io.smallrye.mutiny.Uni;

/**
 * Reads a realm's scope catalogue from the tenant registry (ADR-IAM-010, "A realm's scope
 * catalogue"), for the endpoints that bound a request by it before any client is authenticated: the
 * authorization endpoint and its sign-in and consent steps.
 *
 * <p>A tenant missing from the registry has {@link ScopeCatalogue#NOT_DECLARED}, the behaviour every
 * realm had before catalogues: such a tenant is issued no token anyway ({@link TenantAdmission}), and
 * refusing its request here as {@code invalid_scope} would name the wrong reason. An unreadable
 * registry fails the {@code Uni}, never a default.
 */
public final class RealmScopes {

    private final TenantRegistryPort registry;

    /** @param registry the tenant registry (never {@code null}) */
    public RealmScopes(TenantRegistryPort registry) {
        if (registry == null) {
            throw new IllegalArgumentException("registry must not be null");
        }
        this.registry = registry;
    }

    /**
     * @param realm the realm (never {@code null})
     * @return its tenant's catalogue, {@link ScopeCatalogue#NOT_DECLARED} when it declares none or is
     *         not registered
     */
    public Uni<ScopeCatalogue> of(RealmKey realm) {
        if (realm == null) {
            throw new IllegalArgumentException("realm must not be null");
        }
        return registry.find(realm.tenant())
                .map(found -> found.map(RegisteredTenant::scopes).orElse(ScopeCatalogue.NOT_DECLARED));
    }
}
