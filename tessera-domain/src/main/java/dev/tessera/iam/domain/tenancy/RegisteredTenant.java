package dev.tessera.iam.domain.tenancy;

/**
 * A tenant as the tenant registry holds it (ADR-IAM-003 D1, ADR-IAM-010 D2): only the tenant, its
 * security profile, its status and its scope catalogue, never anything joined from tenant data.
 *
 * @param tenantId the tenant (never {@code null})
 * @param profile  its security profile (never {@code null})
 * @param status   its status (never {@code null})
 * @param scopes   its scope catalogue, {@link ScopeCatalogue#NOT_DECLARED} when it declares none
 *                 (never {@code null})
 */
public record RegisteredTenant(TenantId tenantId, SecurityProfile profile, TenantStatus status, ScopeCatalogue scopes) {

    public RegisteredTenant {
        if (tenantId == null) {
            throw new IllegalArgumentException("RegisteredTenant tenantId must not be null");
        }
        if (profile == null) {
            throw new IllegalArgumentException("RegisteredTenant profile must not be null");
        }
        if (status == null) {
            throw new IllegalArgumentException("RegisteredTenant status must not be null");
        }
        if (scopes == null) {
            throw new IllegalArgumentException("RegisteredTenant scopes must not be null");
        }
    }

    /** A tenant that declares no scope catalogue. */
    public RegisteredTenant(TenantId tenantId, SecurityProfile profile, TenantStatus status) {
        this(tenantId, profile, status, ScopeCatalogue.NOT_DECLARED);
    }

    /** Whether the tenant may be issued tokens. */
    public boolean isActive() {
        return status == TenantStatus.ACTIVE;
    }
}
