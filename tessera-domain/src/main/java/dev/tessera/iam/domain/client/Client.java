package dev.tessera.iam.domain.client;

import dev.tessera.iam.domain.client.grant.GrantType;
import dev.tessera.iam.domain.tenancy.RealmKey;
import java.time.Instant;
import java.util.Set;

/**
 * A registered OAuth2/OIDC client.
 *
 * <p>Sealed into exactly two kinds, replacing Keycloak's mutable {@code ClientModel}
 * with an immutable, type-distinguished pair:
 * <ul>
 *   <li>{@link ConfidentialClient} — can hold credentials and authenticates to the
 *       token endpoint via a {@link ClientAuthMethod};</li>
 *   <li>{@link PublicClient} — cannot keep a secret, so it is PKCE-S256 + DPoP-bound
 *       <em>by construction</em> (no secret field exists to misuse).</li>
 * </ul>
 *
 * <p>The split being sealed lets the token/auth pipeline switch exhaustively over
 * client kind with no {@code default} branch.
 */
public sealed interface Client permits ConfidentialClient, PublicClient {

    /** Stable internal identity of this client. */
    ClientId id();

    /** The realm (tenant key) this client is registered in. */
    RealmKey realm();

    /**
     * The grant types this client is permitted to use.
     *
     * <p>Returned as an unmodifiable, defensively-copied set; the WON'T-list grants
     * are unrepresentable by {@link GrantType}'s sealing.
     *
     * @return an immutable view of the allowed grants
     */
    Set<GrantType> allowedGrants();

    /**
     * The redirect URIs registered for this client — the exact-match allow-list the
     * {@code /authorize} endpoint validates the requested {@code redirect_uri} against
     * before issuing a code. Returned as an unmodifiable set; may be empty (a client with
     * no registered URI can complete no authorization-code flow).
     *
     * @return an immutable view of the registered redirect URIs
     */
    Set<String> redirectUris();

    /**
     * The post-logout redirect URIs registered for this client (OpenID Connect RP-Initiated
     * Logout 1.0 §3.1): the exact-match allow-list the end-session endpoint validates a
     * requested {@code post_logout_redirect_uri} against before redirecting. Separate from
     * {@link #redirectUris()}: a URI registered to receive a code is not thereby a place the
     * end-session endpoint may send a browser. Returned as an unmodifiable set; may be empty
     * (such a client is never redirected after logout).
     *
     * @return an immutable view of the registered post-logout redirect URIs
     */
    Set<String> postLogoutRedirectUris();

    /**
     * The theme this client's sign-in page shows, from its registration. Never taken from a
     * request.
     *
     * @return the theme, or {@code null} when the registration names none
     */
    SignInTheme signInTheme();

    /**
     * The scopes this client may request on the authorization-code grant, for tokens issued for
     * a person. {@code openid} is always allowed and need not be listed; any other scope must be.
     * Separate from a confidential client's {@code client_credentials} scopes, which it receives
     * for itself. Returned as an unmodifiable set; may be empty.
     *
     * @return an immutable view of the registered user scopes
     */
    Set<String> userScopes();

    /**
     * The resources ({@code aud}) a token issued for a person may name (ADR-IAM-009 D3,
     * {@code oauth_client.user_audiences}). Each is an absolute URI with no fragment, compared by
     * exact string. Separate from a confidential client's {@code client_credentials} audiences,
     * and neither feeds the other. An empty list means the client obtains no token for a person.
     * Returned as an unmodifiable set.
     *
     * @return an immutable view of the registered user audiences
     */
    Set<String> userAudiences();

    /**
     * The resource this client is, for the audience comparison at introspection (ADR-IAM-009 D3,
     * {@code oauth_client.resource_identifier}): an introspecting client gets {@code active: true}
     * for an access token only if this is in its {@code aud}, or the token was issued to it.
     *
     * @return the identifier, or {@code null} for a client that is no resource (it then sees only
     *         its own tokens). A public client cannot introspect and has none.
     */
    default String resourceIdentifier() {
        return null;
    }

    /**
     * How this client's tokens are bound (ADR-IAM-009 D1, {@code oauth_client.sender_constraint}):
     * required, and never selected by a request.
     *
     * @return the registered mode; {@link SenderConstraint#DPOP} for every public client
     */
    SenderConstraint senderConstraint();

    /**
     * The earliest creation time a refresh family may have to still be honoured
     * ({@code oauth_client.grants_valid_after}, ADR-IAM-009 D5): a family created before it is
     * refused at refresh. It is how an operator revokes every grant of one client without a
     * network endpoint.
     *
     * @return the time, or {@code null} when no family is refused on this ground
     */
    default Instant grantsValidAfter() {
        return null;
    }
}
