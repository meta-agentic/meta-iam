package dev.tessera.iam.application;

import dev.tessera.iam.application.port.out.UserProfilePort;
import dev.tessera.iam.domain.authflow.UserProfile;
import dev.tessera.iam.domain.tenancy.RegisteredTenant;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import dev.tessera.iam.domain.tenancy.TenantStatus;
import io.smallrye.mutiny.Uni;
import java.util.Optional;

/** A profile check that holds every tenant registered, active and on {@code standard}. */
public final class StandardProfiles {

    /** Every tenant on {@code standard}, so every client conforms. */
    public static final ClientProfileCheck CHECK = new ClientProfileCheck(tenant -> Uni.createFrom().item(
            Optional.of(new RegisteredTenant(tenant, SecurityProfile.STANDARD, TenantStatus.ACTIVE))));

    /** Every tenant registered and active, declaring no scope catalogue. */
    public static final RealmScopes NO_CATALOGUE = new RealmScopes(tenant -> Uni.createFrom().item(
            Optional.of(new RegisteredTenant(tenant, SecurityProfile.STANDARD, TenantStatus.ACTIVE))));

    /** A profile check under which every tenant is on {@code standard} and declares {@code catalogue}. */
    public static ClientProfileCheck checkWith(ScopeCatalogue catalogue) {
        return new ClientProfileCheck(tenant -> Uni.createFrom().item(
                Optional.of(new RegisteredTenant(tenant, SecurityProfile.STANDARD, TenantStatus.ACTIVE, catalogue))));
    }

    /**
     * A profile check under which the installation offers {@code offered} and every tenant is on
     * {@code standard} and declares {@code catalogue}.
     */
    public static ClientProfileCheck checkWith(ScopeCatalogue offered, ScopeCatalogue catalogue) {
        dev.tessera.iam.application.port.out.TenantRegistryPort registry = tenant -> Uni.createFrom().item(
                Optional.of(new RegisteredTenant(tenant, SecurityProfile.STANDARD, TenantStatus.ACTIVE, catalogue)));
        return new ClientProfileCheck(registry, new RealmScopes(registry, offered));
    }

    /** Every tenant registered and active, declaring {@code catalogue}. */
    public static RealmScopes scopesWith(ScopeCatalogue catalogue) {
        return new RealmScopes(tenant -> Uni.createFrom().item(
                Optional.of(new RegisteredTenant(tenant, SecurityProfile.STANDARD, TenantStatus.ACTIVE, catalogue))));
    }

    /** No user has a profile: ID tokens carry no email or name. */
    public static final UserProfilePort NO_USER_PROFILES = (realm, subject) -> Uni.createFrom().item(UserProfile.EMPTY);

    private StandardProfiles() {
    }
}
