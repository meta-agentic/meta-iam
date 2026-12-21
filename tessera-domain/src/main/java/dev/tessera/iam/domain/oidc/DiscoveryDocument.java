package dev.tessera.iam.domain.oidc;

import java.util.List;

/**
 * The OpenID Provider metadata document (OpenID Connect Discovery 1.0 / RFC 8414),
 * assembled as pure data. Every {@code *_supported} value is copied from an
 * {@link OidcCapabilities} declaration, and the endpoint URLs are derived from the
 * configured {@code issuer}, so the document is a faithful projection of what the server
 * enforces — it advertises nothing the server would not honour.
 *
 * <p>This is a framework-free value: the REST adapter maps it to the wire DTO with the
 * canonical snake_case member names.
 *
 * @param issuer                          the exact configured issuer identifier
 * @param authorizationEndpoint           the authorization endpoint URL
 * @param tokenEndpoint                   the token endpoint URL
 * @param userinfoEndpoint                the UserInfo endpoint URL (OpenID Connect Core 1.0 §5.3)
 * @param jwksUri                         the JWK Set endpoint URL
 * @param endSessionEndpoint              the RP-initiated logout endpoint URL
 * @param responseTypesSupported          offered OAuth2 response types
 * @param grantTypesSupported             offered OAuth2 grant types
 * @param subjectTypesSupported           offered subject identifier types
 * @param idTokenSigningAlgValuesSupported algorithms used to sign ID Tokens
 * @param codeChallengeMethodsSupported   offered PKCE code-challenge methods
 * @param tokenEndpointAuthMethodsSupported client authentication methods at the token
 *                                          endpoint
 * @param tokenEndpointAuthSigningAlgValuesSupported algorithms accepted for a client assertion
 * @param scopesSupported                offered OAuth2 scopes
 * @param dpopSigningAlgValuesSupported   algorithms accepted for DPoP proofs
 * @param claimsSupported                 claims the ID token can carry (OIDC Discovery §3)
 * @param tlsClientCertificateBoundAccessTokens whether access tokens are certificate-bound
 * @param revocationEndpoint              the token revocation endpoint URL (RFC 7009)
 * @param revocationEndpointAuthMethodsSupported client authentication methods at the revocation
 *                                          endpoint
 * @param revocationEndpointAuthSigningAlgValuesSupported algorithms accepted for a client assertion
 *                                          there
 * @param introspectionEndpoint           the token introspection endpoint URL (RFC 7662)
 * @param introspectionEndpointAuthMethodsSupported client authentication methods at the
 *                                          introspection endpoint
 * @param introspectionEndpointAuthSigningAlgValuesSupported algorithms accepted for a client
 *                                          assertion there
 * @param authorizationResponseIssParameterSupported whether authorization responses carry
 *                                          {@code iss} (RFC 9207)
 */
public record DiscoveryDocument(
        String issuer,
        String authorizationEndpoint,
        String tokenEndpoint,
        String userinfoEndpoint,
        String jwksUri,
        String endSessionEndpoint,
        List<String> responseTypesSupported,
        List<String> grantTypesSupported,
        List<String> subjectTypesSupported,
        List<String> idTokenSigningAlgValuesSupported,
        List<String> codeChallengeMethodsSupported,
        List<String> tokenEndpointAuthMethodsSupported,
        List<String> tokenEndpointAuthSigningAlgValuesSupported,
        List<String> scopesSupported,
        List<String> dpopSigningAlgValuesSupported,
        List<String> claimsSupported,
        boolean tlsClientCertificateBoundAccessTokens,
        String revocationEndpoint,
        List<String> revocationEndpointAuthMethodsSupported,
        List<String> revocationEndpointAuthSigningAlgValuesSupported,
        String introspectionEndpoint,
        List<String> introspectionEndpointAuthMethodsSupported,
        List<String> introspectionEndpointAuthSigningAlgValuesSupported,
        boolean authorizationResponseIssParameterSupported) {

    public DiscoveryDocument {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("DiscoveryDocument issuer must not be null or blank");
        }
        responseTypesSupported = List.copyOf(responseTypesSupported);
        grantTypesSupported = List.copyOf(grantTypesSupported);
        subjectTypesSupported = List.copyOf(subjectTypesSupported);
        idTokenSigningAlgValuesSupported = List.copyOf(idTokenSigningAlgValuesSupported);
        codeChallengeMethodsSupported = List.copyOf(codeChallengeMethodsSupported);
        tokenEndpointAuthMethodsSupported = List.copyOf(tokenEndpointAuthMethodsSupported);
        tokenEndpointAuthSigningAlgValuesSupported = List.copyOf(tokenEndpointAuthSigningAlgValuesSupported);
        scopesSupported = List.copyOf(scopesSupported);
        dpopSigningAlgValuesSupported = List.copyOf(dpopSigningAlgValuesSupported);
        claimsSupported = List.copyOf(claimsSupported);
        revocationEndpointAuthMethodsSupported = List.copyOf(revocationEndpointAuthMethodsSupported);
        revocationEndpointAuthSigningAlgValuesSupported = List.copyOf(revocationEndpointAuthSigningAlgValuesSupported);
        introspectionEndpointAuthMethodsSupported = List.copyOf(introspectionEndpointAuthMethodsSupported);
        introspectionEndpointAuthSigningAlgValuesSupported =
                List.copyOf(introspectionEndpointAuthSigningAlgValuesSupported);
    }

    /**
     * Assembles the discovery document for a configured {@code issuer} from an enforced
     * capability set. The endpoint URLs are the canonical issuer-relative paths
     * ({@code /authorize}, {@code /token}, {@code /jwks}); advertising them is required by
     * OIDC Discovery. {@code /end_session} is advertised as {@code end_session_endpoint}
     * (OpenID Connect RP-Initiated Logout 1.0 §2.1), which a relying party needs to find to
     * end the user's session here. {@code /revoke} and {@code /introspect} are advertised as
     * {@code revocation_endpoint} and {@code introspection_endpoint} (RFC 8414 §2), each with the
     * client authentication methods it verifies. The {@code *_supported} values are copied verbatim from {@code caps},
     * so the document can advertise only what the server enforces.
     *
     * <p>{@code /userinfo} is advertised as {@code userinfo_endpoint}, RECOMMENDED metadata in OpenID
     * Connect Discovery 1.0 §3, because the server serves it: the member was added with the endpoint
     * and never before, as the "discovery never lies" invariant this record exists to hold requires.
     *
     * @param issuer the exact configured issuer identifier (must not be blank)
     * @param caps   the enforced capability set
     * @return the assembled discovery document
     */
    public static DiscoveryDocument forIssuer(String issuer, OidcCapabilities caps) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("issuer must not be null or blank");
        }
        String base = stripTrailingSlash(issuer);
        return new DiscoveryDocument(
                issuer,
                base + "/authorize",
                base + "/token",
                base + "/userinfo",
                base + "/jwks",
                base + "/end_session",
                caps.responseTypesSupported(),
                caps.grantTypesSupported(),
                caps.subjectTypesSupported(),
                caps.idTokenSigningAlgValuesSupported(),
                caps.codeChallengeMethodsSupported(),
                caps.tokenEndpointAuthMethodsSupported(),
                caps.tokenEndpointAuthSigningAlgValuesSupported(),
                caps.scopesSupported(),
                caps.dpopSigningAlgValuesSupported(),
                caps.claimsSupported(),
                caps.tlsClientCertificateBoundAccessTokens(),
                base + "/revoke",
                caps.revocationEndpointAuthMethodsSupported(),
                caps.revocationEndpointAuthSigningAlgValuesSupported(),
                base + "/introspect",
                caps.introspectionEndpointAuthMethodsSupported(),
                caps.introspectionEndpointAuthSigningAlgValuesSupported(),
                caps.authorizationResponseIssParameterSupported());
    }

    private static String stripTrailingSlash(String issuer) {
        return issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
    }
}
