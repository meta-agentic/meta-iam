package dev.tessera.iam.domain.oidc;

import dev.tessera.iam.domain.client.ProfileConformance;
import dev.tessera.iam.domain.signingkey.SigningAlgorithm;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.util.Arrays;
import java.util.List;

/**
 * The authoritative, immutable declaration of what the authorization server enforces:
 * every {@code *_supported} value the OIDC discovery document advertises is read from
 * this record, and the same record is the single source of truth that request-time
 * enforcement (the token, authorization and client-registration paths) consults. Because
 * both the advertised metadata and the runtime checks derive from one declaration, the
 * discovery document can never claim a capability the server would actually reject —
 * <em>discovery never lies</em>.
 *
 * <p>All members are unmodifiable lists of stable string tokens, in the exact form they
 * appear on the wire (RFC 8414 / OpenID Connect Discovery 1.0). This type is pure data:
 * it carries no framework dependency and no behaviour beyond construction.
 *
 * @param responseTypesSupported           the OAuth2 {@code response_type} values offered
 * @param grantTypesSupported              the OAuth2 {@code grant_type} values offered
 * @param codeChallengeMethodsSupported    the PKCE {@code code_challenge_method} values
 * @param tokenEndpointAuthMethodsSupported the client authentication methods offered at
 *                                          the token endpoint
 * @param tokenEndpointAuthSigningAlgValuesSupported the JWS algorithms accepted for a client
 *                                          assertion; empty when {@code private_key_jwt} is not
 *                                          offered
 * @param subjectTypesSupported            the OIDC subject identifier types offered
 * @param idTokenSigningAlgValuesSupported the JWS algorithms used to sign ID Tokens
 * @param dpopSigningAlgValuesSupported    the JWS algorithms accepted for DPoP proofs
 * @param scopesSupported                  the OAuth2 scopes offered: the realm's scope catalogue,
 *                                          the same one its requests are bounded by (ADR-IAM-010)
 * @param claimsSupported                  the claims the ID token can carry (OIDC Discovery §3)
 * @param tlsClientCertificateBoundAccessTokens whether the server issues certificate-bound
 *                                          (mTLS sender-constrained) access tokens: only while it
 *                                          believes the client certificate (ADR-IAM-009 D1)
 * @param revocationEndpointAuthMethodsSupported the client authentication methods the revocation
 *                                          endpoint verifies (RFC 8414 §2, RFC 7009)
 * @param revocationEndpointAuthSigningAlgValuesSupported the JWS algorithms accepted for a client
 *                                          assertion there; empty when no assertion method is offered
 * @param introspectionEndpointAuthMethodsSupported the client authentication methods the
 *                                          introspection endpoint verifies (RFC 8414 §2, RFC 7662)
 * @param introspectionEndpointAuthSigningAlgValuesSupported the JWS algorithms accepted for a client
 *                                          assertion there; empty when no assertion method is offered
 * @param authorizationResponseIssParameterSupported whether every authorization response carries the
 *                                          {@code iss} parameter (RFC 9207 §3)
 */
public record OidcCapabilities(
        List<String> responseTypesSupported,
        List<String> grantTypesSupported,
        List<String> codeChallengeMethodsSupported,
        List<String> tokenEndpointAuthMethodsSupported,
        List<String> tokenEndpointAuthSigningAlgValuesSupported,
        List<String> subjectTypesSupported,
        List<String> idTokenSigningAlgValuesSupported,
        List<String> dpopSigningAlgValuesSupported,
        List<String> scopesSupported,
        List<String> claimsSupported,
        boolean tlsClientCertificateBoundAccessTokens,
        List<String> revocationEndpointAuthMethodsSupported,
        List<String> revocationEndpointAuthSigningAlgValuesSupported,
        List<String> introspectionEndpointAuthMethodsSupported,
        List<String> introspectionEndpointAuthSigningAlgValuesSupported,
        boolean authorizationResponseIssParameterSupported) {

    public OidcCapabilities {
        responseTypesSupported = List.copyOf(responseTypesSupported);
        grantTypesSupported = List.copyOf(grantTypesSupported);
        codeChallengeMethodsSupported = List.copyOf(codeChallengeMethodsSupported);
        tokenEndpointAuthMethodsSupported = List.copyOf(tokenEndpointAuthMethodsSupported);
        tokenEndpointAuthSigningAlgValuesSupported = List.copyOf(tokenEndpointAuthSigningAlgValuesSupported);
        subjectTypesSupported = List.copyOf(subjectTypesSupported);
        idTokenSigningAlgValuesSupported = List.copyOf(idTokenSigningAlgValuesSupported);
        dpopSigningAlgValuesSupported = List.copyOf(dpopSigningAlgValuesSupported);
        scopesSupported = List.copyOf(scopesSupported);
        claimsSupported = List.copyOf(claimsSupported);
        revocationEndpointAuthMethodsSupported = List.copyOf(revocationEndpointAuthMethodsSupported);
        revocationEndpointAuthSigningAlgValuesSupported = List.copyOf(revocationEndpointAuthSigningAlgValuesSupported);
        introspectionEndpointAuthMethodsSupported = List.copyOf(introspectionEndpointAuthMethodsSupported);
        introspectionEndpointAuthSigningAlgValuesSupported =
                List.copyOf(introspectionEndpointAuthSigningAlgValuesSupported);
    }

    /**
     * The JWS algorithms a {@code private_key_jwt} client assertion (RFC 7523) may be signed with:
     * asymmetric only, so neither {@code none} nor an HMAC keyed with a public key can verify.
     */
    public static final List<String> ID_TOKEN_CLAIMS = List.of(
            "iss", "sub", "aud", "iat", "exp", "nonce", "realm_tenant", "realm_baseline",
            "email", "email_verified", "name");

    public static final List<String> CLIENT_ASSERTION_SIGNING_ALGS = List.of("ES256", "PS256", "RS256");

    /**
     * The enforced capability set for the baseline ("Starter") tier. This is the exact,
     * deliberately narrow surface the server stands behind:
     *
     * <ul>
     *   <li>only the Authorization Code flow ({@code response_type=code}); the implicit
     *       and resource-owner-password flows are <strong>not</strong> offered;</li>
     *   <li>only {@code authorization_code} and {@code refresh_token} grants;</li>
     *   <li>PKCE is mandatory with {@code S256} only — the {@code plain} method is
     *       rejected;</li>
     *   <li>client authentication via {@code client_secret_basic} or {@code client_secret_post},
     *       {@code private_key_jwt} where the {@code client_credentials} grant is served (the
     *       one grant that accepts a client assertion), and {@code none} for a public client, which
     *       the standard profile serves;</li>
     *   <li>token signing with asymmetric algorithms only (derived from the signing
     *       algorithm model — symmetric {@code HS*} MACs are unrepresentable and can
     *       never appear here);</li>
     *   <li>DPoP-bound access tokens; certificate-bound ones are not advertised, because this
     *       set states no certificate is believed.</li>
     * </ul>
     *
     * @return the enforced Starter-tier capability set
     */
    public static OidcCapabilities enforced() {
        return enforced(false);
    }

    /**
     * The enforced capability set, with the {@code client_credentials} grant (RFC 6749 §4.4) and
     * {@code private_key_jwt} client authentication advertised exactly when the deployment serves
     * the grant.
     *
     * @param clientCredentials whether the token endpoint serves {@code client_credentials}
     * @return the enforced capability set
     */
    public static OidcCapabilities enforced(boolean clientCredentials) {
        return enforced(SecurityProfile.STANDARD, clientCredentials);
    }

    /**
     * The capability set a tenant's security profile enforces (ADR-IAM-010 D2). Discovery
     * advertises exactly this, so a profile that is not built has no capability set.
     *
     * @param profile           the tenant's profile (never {@code null})
     * @param clientCredentials whether the token endpoint serves {@code client_credentials}
     * @return the enforced capability set
     * @throws IllegalArgumentException if the profile is not available
     */
    public static OidcCapabilities enforced(SecurityProfile profile, boolean clientCredentials) {
        return enforced(profile, clientCredentials, false);
    }

    /**
     * The capability set a tenant's security profile enforces, on a deployment that does or does
     * not believe the client certificate. {@code tls_client_certificate_bound_access_tokens} is
     * true exactly when it does, because an {@code mtls} client is refused anywhere else
     * (ADR-IAM-009 D1 consequence 4, ADR-IAM-010 D6).
     *
     * @param profile              the tenant's profile (never {@code null})
     * @param clientCredentials    whether the token endpoint serves {@code client_credentials}
     * @param certificatesBelieved whether the deployment believes the client certificate its edge forwards
     * @return the enforced capability set
     * @throws IllegalArgumentException if the profile is not available
     */
    public static OidcCapabilities enforced(
            SecurityProfile profile, boolean clientCredentials, boolean certificatesBelieved) {
        if (profile == null || !profile.isAvailable()) {
            throw new IllegalArgumentException("no capability set for an unavailable profile: " + profile);
        }
        List<String> asymmetricSigningAlgs = asymmetricSigningAlgValues();
        List<String> grants = clientCredentials
                ? List.of("authorization_code", "refresh_token", "client_credentials")
                : List.of("authorization_code", "refresh_token");
        // A public client is served (identified by its client_id alone, PKCE its proof) exactly where
        // the profile admits one, so "none" is advertised exactly there.
        boolean publicClients = ProfileConformance.admitsPublicClients(profile);
        return new OidcCapabilities(
                List.of("code"),
                grants,
                List.of("S256"),
                tokenEndpointAuthMethods(clientCredentials, publicClients),
                clientCredentials ? CLIENT_ASSERTION_SIGNING_ALGS : List.of(),
                List.of("public"),
                asymmetricSigningAlgs,
                // DPoP proof algorithms accepted at the token endpoint, for every client on dpop. Narrower than the token
                // signing set on purpose: the bundled proof validator verifies ES256 (the de-facto
                // DPoP algorithm), so discovery advertises exactly that — accepting EdDSA proofs is
                // a follow-up. "Discovery never lies": this list equals what is enforced.
                List.of("ES256"),
                // The server-wide default; a realm that declares a scope catalogue publishes its own
                // (forRealm), and the same catalogue bounds its requests.
                ScopeCatalogue.SERVER_DEFAULT,
                // Exactly what an ID token can carry: the registered claims, the realm claims, and
                // the profile claims the email and profile scopes release (IssuedTokenClaims).
                ID_TOKEN_CLAIMS,
                certificatesBelieved,
                revocationEndpointAuthMethods(publicClients),
                // /revoke and /introspect verify a JWT client assertion whatever grants are served,
                // with the token endpoint's verifier and algorithms (RFC 8414 §2 requires the list
                // wherever private_key_jwt is).
                CLIENT_ASSERTION_SIGNING_ALGS,
                INTROSPECTION_AUTH_METHODS,
                CLIENT_ASSERTION_SIGNING_ALGS,
                // Every authorization response, success or error, from /authorize or the hosted
                // sign-in and consent steps, carries iss (AuthorizationResponses).
                true);
    }

    /**
     * The client authentication methods the token endpoint verifies: a secret in the
     * {@code Authorization} header or in the body, a JWT client assertion where the
     * {@code client_credentials} grant is served (the one grant that accepts one), and {@code none}
     * where public clients are served (RFC 7591 §2 names the methods). {@code tls_client_auth} is
     * never listed: no mTLS client authentication is verified.
     *
     * @param clientCredentials whether the token endpoint serves {@code client_credentials}
     * @param publicClients     whether a public client is served
     * @return the methods, in a stable order
     */
    public static List<String> tokenEndpointAuthMethods(boolean clientCredentials, boolean publicClients) {
        List<String> methods = new java.util.ArrayList<>(List.of("client_secret_basic", "client_secret_post"));
        if (clientCredentials) {
            methods.add("private_key_jwt");
        }
        if (publicClients) {
            methods.add("none");
        }
        return List.copyOf(methods);
    }

    /**
     * The client authentication methods the revocation endpoint verifies: a secret either way and a
     * JWT client assertion, always, and a public client's {@code client_id} alone where public clients
     * are served, so it can revoke the tokens issued to it (RFC 7009 §2.1). Stated because RFC 8414 §2
     * makes {@code client_secret_basic} alone the default when the member is omitted.
     *
     * @param publicClients whether a public client is served
     * @return the methods, in a stable order
     */
    public static List<String> revocationEndpointAuthMethods(boolean publicClients) {
        return publicClients
                ? List.of("client_secret_basic", "client_secret_post", "private_key_jwt", "none")
                : INTROSPECTION_AUTH_METHODS;
    }

    /**
     * The client authentication methods the introspection endpoint verifies: a secret either way and
     * a JWT client assertion. A public client cannot introspect (RFC 7662 §4), so {@code none} is
     * never listed.
     */
    public static final List<String> INTROSPECTION_AUTH_METHODS =
            List.of("client_secret_basic", "client_secret_post", "private_key_jwt");

    /**
     * This capability set for a realm with the given scope catalogue: {@code scopes_supported} is
     * what the catalogue {@linkplain ScopeCatalogue#published() publishes}, because its token and
     * authorization endpoints refuse any other value (RFC 8414 §2, OpenID Connect Discovery 1.0 §3).
     *
     * @param catalogue the realm's catalogue (never {@code null})
     * @return the same capability set with the realm's {@code scopes_supported}
     */
    public OidcCapabilities forRealm(ScopeCatalogue catalogue) {
        if (catalogue == null) {
            throw new IllegalArgumentException("catalogue must not be null");
        }
        return new OidcCapabilities(responseTypesSupported, grantTypesSupported, codeChallengeMethodsSupported,
                tokenEndpointAuthMethodsSupported, tokenEndpointAuthSigningAlgValuesSupported, subjectTypesSupported,
                idTokenSigningAlgValuesSupported, dpopSigningAlgValuesSupported, catalogue.published(),
                claimsSupported, tlsClientCertificateBoundAccessTokens, revocationEndpointAuthMethodsSupported,
                revocationEndpointAuthSigningAlgValuesSupported, introspectionEndpointAuthMethodsSupported,
                introspectionEndpointAuthSigningAlgValuesSupported, authorizationResponseIssParameterSupported);
    }

    /**
     * The JWS {@code alg} identifiers offered for token signing, derived directly from
     * the signing-algorithm model. That model can only represent asymmetric algorithms
     * (symmetric {@code HS*} MACs are deliberately unrepresentable), so this list is
     * asymmetric by construction and an {@code HS*} value can never leak into discovery.
     */
    private static List<String> asymmetricSigningAlgValues() {
        return Arrays.stream(SigningAlgorithm.values())
                .map(SigningAlgorithm::algIdentifier)
                .toList();
    }
}
