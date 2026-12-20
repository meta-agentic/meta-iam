package dev.tessera.iam.application;

import dev.tessera.iam.application.port.out.TenantRegistryPort;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientUse;
import dev.tessera.iam.domain.client.ProfileConformance;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.RegisteredTenant;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import io.smallrye.mutiny.Uni;

/**
 * Applies {@link ProfileConformance} to a client that just authenticated, with its tenant's profile
 * read from the registry (ADR-IAM-010 D2: enforced at use). Every service that authenticates a
 * client folds this into its authentication result, so a client that does not meet the profile
 * fails exactly as a failed authentication does: {@code invalid_client}, with the reason logged.
 * {@code ClientProfileCheckArchTest} pins that each of them depends on it.
 */
public final class ClientProfileCheck {

    private static final System.Logger LOG = System.getLogger(ClientProfileCheck.class.getName());

    private final TenantRegistryPort registry;
    private final RealmScopes scopes;

    /**
     * @param registry the tenant registry (never {@code null})
     * @param scopes   the scopes offered per realm, over the same registry (never {@code null})
     */
    public ClientProfileCheck(TenantRegistryPort registry, RealmScopes scopes) {
        if (registry == null || scopes == null) {
            throw new IllegalArgumentException("registry and scopes must not be null");
        }
        this.registry = registry;
        this.scopes = scopes;
    }

    /** With no installation scope set configured. */
    public ClientProfileCheck(TenantRegistryPort registry) {
        this(registry, new RealmScopes(registry));
    }

    /**
     * The scopes offered per realm (ADR-IAM-010): what bounds the scopes a grant issues, and the profile
     * claims an ID token releases.
     */
    public RealmScopes scopes() {
        return scopes;
    }

    /**
     * Folds the profile check into an authentication result.
     *
     * @param authenticated whether the client authenticated; when {@code false} nothing is read
     * @param realm         the realm the client authenticated in (never {@code null})
     * @param client        the authenticated client; may be {@code null} only when not authenticated
     * @param use           what it authenticated for (never {@code null})
     * @return {@code true} only if it authenticated and meets its tenant's profile. An unregistered
     *         tenant is {@code false}. An unreadable registry fails the {@code Uni}.
     */
    public Uni<Boolean> andConforms(boolean authenticated, RealmKey realm, Client client, ClientUse use) {
        return conformingProfile(authenticated, realm, client, use).map(profile -> profile != null);
    }

    /**
     * Folds the profile check into an authentication result, and gives the profile it was met
     * under, for a grant that decides the token's binding from it (ADR-IAM-009 D1).
     *
     * @param authenticated whether the client authenticated; when {@code false} nothing is read
     * @param realm         the realm the client authenticated in (never {@code null})
     * @param client        the authenticated client; may be {@code null} only when not authenticated
     * @param use           what it authenticated for (never {@code null})
     * @return the tenant's profile, or {@code null} when the client did not authenticate or does not
     *         meet it, exactly where {@link #andConforms} is {@code false}. An unreadable registry
     *         fails the {@code Uni}.
     */
    public Uni<SecurityProfile> conformingProfile(boolean authenticated, RealmKey realm, Client client, ClientUse use) {
        return conformingTenant(authenticated, realm, client, use)
                .map(tenant -> tenant == null ? null : tenant.profile());
    }

    /**
     * Folds the profile check into an authentication result, and gives the tenant it was met in: its
     * profile, for a grant that decides the token's binding from it (ADR-IAM-009 D1), and its scope
     * catalogue, which bounds the scopes the grant may issue (ADR-IAM-010).
     *
     * @param authenticated whether the client authenticated; when {@code false} nothing is read
     * @param realm         the realm the client authenticated in (never {@code null})
     * @param client        the authenticated client; may be {@code null} only when not authenticated
     * @param use           what it authenticated for (never {@code null})
     * @return the registered tenant, or {@code null} exactly where {@link #andConforms} is
     *         {@code false}. An unreadable registry fails the {@code Uni}.
     */
    public Uni<RegisteredTenant> conformingTenant(boolean authenticated, RealmKey realm, Client client, ClientUse use) {
        if (!authenticated) {
            return Uni.createFrom().nullItem();
        }
        return registry.find(realm.tenant()).map(found -> {
            if (found.isEmpty()) {
                LOG.log(System.Logger.Level.WARNING,
                        "client {0} refused: tenant {1} is not in the tenant registry",
                        client.id().value(), realm.tenant().value());
                return null;
            }
            SecurityProfile profile = found.get().profile();
            ProfileConformance.Verdict verdict = ProfileConformance.check(profile, client, use);
            if (verdict instanceof ProfileConformance.Verdict.Fails fails) {
                LOG.log(System.Logger.Level.WARNING, "client {0} refused under the {1} profile: {2}",
                        client.id().value(), profile.wireName(), fails.reason());
                return null;
            }
            return found.get();
        });
    }

    /**
     * Whether the realm's tenant is registered and active, for an endpoint that answers a suspended
     * tenant without refusing the caller's authentication: {@code /introspect} reports its tokens
     * inactive (ADR-IAM-003 D1 consequence 2). The reason is logged when it is not.
     *
     * @param realm the realm a token is evaluated in (never {@code null})
     * @return {@code false} for an unregistered or a suspended tenant. An unreadable registry fails
     *         the {@code Uni}.
     */
    public Uni<Boolean> isServed(RealmKey realm) {
        if (realm == null) {
            throw new IllegalArgumentException("realm must not be null");
        }
        return registry.find(realm.tenant()).map(found -> {
            if (found.isEmpty()) {
                LOG.log(System.Logger.Level.WARNING,
                        "tokens of tenant {0} reported inactive: it is not in the tenant registry",
                        realm.tenant().value());
                return Boolean.FALSE;
            }
            if (!found.get().isActive()) {
                LOG.log(System.Logger.Level.WARNING, "tokens of tenant {0} reported inactive: it is {1}",
                        realm.tenant().value(), found.get().status().wireName());
                return Boolean.FALSE;
            }
            return Boolean.TRUE;
        });
    }
}
