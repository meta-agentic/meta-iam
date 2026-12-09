// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.domain.client;

import dev.tessera.iam.domain.client.grant.GrantType;
import dev.tessera.iam.domain.tenancy.RealmKey;
import java.util.List;
import java.util.Set;

/**
 * Test fixture: confidential clients for tests that are not about the sender constraint. A client
 * built here gets the mode the cut-over gives an existing client (ADR-IAM-009 D4): {@code mtls} if it
 * authenticates by mTLS, {@code dpop} otherwise. Production code always names the mode, because the
 * ADR rejects a mode nobody chose; a test that is about the mode names it through the record's
 * constructor.
 */
public final class ConfidentialClients {

    private ConfidentialClients() {
    }

    /** The mode the cut-over gives a client that authenticates by {@code authMethod}. */
    public static SenderConstraint cutOverMode(ClientAuthMethod authMethod) {
        if (authMethod == null) {
            return null;
        }
        return authMethod == ClientAuthMethod.MTLS ? SenderConstraint.MTLS : SenderConstraint.DPOP;
    }

    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris, Set<String> allowedScopes, Set<String> audiences,
            List<String> roles, Set<String> postLogoutRedirectUris, SignInTheme signInTheme, Set<String> userScopes,
            Set<String> userAudiences, String resourceIdentifier) {
        return new ConfidentialClient(id, realm, allowedGrants, authMethod, redirectUris, allowedScopes, audiences,
                roles, postLogoutRedirectUris, signInTheme, userScopes, userAudiences, resourceIdentifier,
                cutOverMode(authMethod));
    }

    /** A client that is no resource. */
    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris, Set<String> allowedScopes, Set<String> audiences,
            List<String> roles, Set<String> postLogoutRedirectUris, SignInTheme signInTheme, Set<String> userScopes,
            Set<String> userAudiences) {
        return of(id, realm, allowedGrants, authMethod, redirectUris, allowedScopes, audiences, roles,
                postLogoutRedirectUris, signInTheme, userScopes, userAudiences, null);
    }

    /** A client with no resource registered for tokens issued for a person. */
    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris, Set<String> allowedScopes, Set<String> audiences,
            List<String> roles, Set<String> postLogoutRedirectUris, SignInTheme signInTheme, Set<String> userScopes) {
        return of(id, realm, allowedGrants, authMethod, redirectUris, allowedScopes, audiences, roles,
                postLogoutRedirectUris, signInTheme, userScopes, Set.of());
    }

    /** A client with no scopes registered for tokens issued for a person. */
    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris, Set<String> allowedScopes, Set<String> audiences,
            List<String> roles, Set<String> postLogoutRedirectUris, SignInTheme signInTheme) {
        return of(id, realm, allowedGrants, authMethod, redirectUris, allowedScopes, audiences, roles,
                postLogoutRedirectUris, signInTheme, Set.of());
    }

    /** A client whose registration names no sign-in theme. */
    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris, Set<String> allowedScopes, Set<String> audiences,
            List<String> roles, Set<String> postLogoutRedirectUris) {
        return of(id, realm, allowedGrants, authMethod, redirectUris, allowedScopes, audiences, roles,
                postLogoutRedirectUris, null);
    }

    /** A client with no post-logout redirect URI registered. */
    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris, Set<String> allowedScopes, Set<String> audiences,
            List<String> roles) {
        return of(id, realm, allowedGrants, authMethod, redirectUris, allowedScopes, audiences, roles, Set.of());
    }

    /** A client with no {@code client_credentials} scopes, audiences or roles registered. */
    public static ConfidentialClient of(ClientId id, RealmKey realm, Set<GrantType> allowedGrants,
            ClientAuthMethod authMethod, Set<String> redirectUris) {
        return of(id, realm, allowedGrants, authMethod, redirectUris, Set.of(), Set.of(), List.of());
    }
}
