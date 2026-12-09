package dev.tessera.iam.adapter.persistence.client;

import dev.tessera.iam.adapter.persistence.entity.OAuthClientEntity;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ClientId;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.PublicClient;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.SignInTheme;
import dev.tessera.iam.domain.client.grant.AuthorizationCode;
import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.client.grant.GrantType;
import dev.tessera.iam.domain.client.grant.RefreshToken;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Maps a persisted {@link OAuthClientEntity} to the framework-free domain {@link Client}.
 *
 * <p>The domain deliberately excludes secret material, so this mapper carries only identity,
 * realm, kind, the sign-in theme, the allowed-grant set and the registration lists (redirect and
 * post-logout redirect URIs, and for a
 * confidential client its {@code client_credentials} scopes, audiences and roles); the client
 * secret stays in persistence and is verified separately by {@link Argon2ClientSecretVerifier}.
 * Corrupt registry data (an unknown grant token, a confidential client with no auth method, a
 * missing or forbidden sender constraint, a malformed scope, audience or role) fails loudly rather than degrading into a silently weaker
 * client.
 */
final class OAuthClientMapper {

    private OAuthClientMapper() {
    }

    static Client toDomain(OAuthClientEntity entity) {
        RealmKey realm = new RealmKey(new TenantId(entity.tenantId), new BaselineId(entity.baselineId));
        Set<GrantType> grants = parseGrants(entity.allowedGrants);
        Set<String> redirectUris = parseWhitespaceList(entity.redirectUris);
        Set<String> postLogoutRedirectUris = parseWhitespaceList(entity.postLogoutRedirectUris);
        ClientId id = new ClientId(entity.id);
        SignInTheme theme = entity.signInTheme == null ? null : new SignInTheme(entity.signInTheme);
        Set<String> userScopes = parseWhitespaceList(entity.userScopes);
        Set<String> userAudiences = parseWhitespaceList(entity.userAudiences);
        SenderConstraint mode = senderConstraint(entity);
        return switch (entity.clientType) {
            case CONFIDENTIAL -> new ConfidentialClient(id, realm, grants, authMethod(entity), redirectUris,
                    parseWhitespaceList(entity.allowedScopes), parseWhitespaceList(entity.audiences),
                    List.copyOf(parseWhitespaceList(entity.roles)), postLogoutRedirectUris, theme, userScopes,
                    userAudiences, entity.resourceIdentifier, mode, entity.grantsValidAfter);
            case PUBLIC -> {
                if (mode != SenderConstraint.DPOP) {
                    throw new IllegalStateException(
                            "Public client " + entity.id + " has the sender constraint " + mode.wireName());
                }
                yield new PublicClient(id, realm, grants, redirectUris, postLogoutRedirectUris, theme, userScopes,
                        userAudiences, entity.grantsValidAfter);
            }
        };
    }

    /** The stored mode; a missing or unknown one fails loudly rather than defaulting (ADR-IAM-009 D1). */
    private static SenderConstraint senderConstraint(OAuthClientEntity entity) {
        if (entity.senderConstraint == null) {
            throw new IllegalStateException("Client " + entity.id + " has no sender_constraint");
        }
        return SenderConstraint.fromWireName(entity.senderConstraint);
    }

    private static Set<String> parseWhitespaceList(String value) {
        if (value == null || value.isBlank()) {
            return Set.of();
        }
        Set<String> values = new LinkedHashSet<>();
        for (String token : value.split("\\s+")) {
            String trimmed = token.trim();
            if (!trimmed.isEmpty()) {
                values.add(trimmed);
            }
        }
        return values;
    }

    private static ClientAuthMethod authMethod(OAuthClientEntity entity) {
        if (entity.authMethod == null || entity.authMethod.isBlank()) {
            throw new IllegalStateException(
                    "Confidential client " + entity.id + " has no auth_method");
        }
        return ClientAuthMethod.valueOf(entity.authMethod);
    }

    private static Set<GrantType> parseGrants(String allowedGrants) {
        if (allowedGrants == null || allowedGrants.isBlank()) {
            throw new IllegalStateException("oauth_client.allowed_grants must not be empty");
        }
        Set<GrantType> grants = new LinkedHashSet<>();
        for (String token : allowedGrants.split(",")) {
            String value = token.trim();
            if (value.isEmpty()) {
                continue;
            }
            grants.add(toGrant(value));
        }
        if (grants.isEmpty()) {
            throw new IllegalStateException("oauth_client.allowed_grants had no valid grant");
        }
        return grants;
    }

    private static GrantType toGrant(String wireValue) {
        return switch (wireValue) {
            case "authorization_code" -> new AuthorizationCode();
            case "client_credentials" -> new ClientCredentials();
            case "refresh_token" -> new RefreshToken();
            default -> throw new IllegalStateException("Unknown grant_type in registry: " + wireValue);
        };
    }
}
