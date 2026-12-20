package dev.tessera.iam.domain.oidc;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("OidcCapabilities — the enforced capability set is the source of truth")
class OidcCapabilitiesTest {

    @Test
    @DisplayName("enforced() offers only the Authorization Code flow and the secure grants")
    void enforcedFlowAndGrants() {
        OidcCapabilities caps = OidcCapabilities.enforced();

        assertThat(caps.responseTypesSupported()).containsExactly("code");
        assertThat(caps.grantTypesSupported())
                .containsExactly("authorization_code", "refresh_token");
        // Insecure flows are deliberately absent.
        assertThat(caps.responseTypesSupported()).doesNotContain("token", "id_token");
        assertThat(caps.grantTypesSupported()).doesNotContain("implicit", "password");
    }

    @Test
    @DisplayName("PKCE is S256-only — the downgradeable 'plain' method is never offered")
    void pkceIsS256Only() {
        OidcCapabilities caps = OidcCapabilities.enforced();
        assertThat(caps.codeChallengeMethodsSupported()).containsExactly("S256");
        assertThat(caps.codeChallengeMethodsSupported()).doesNotContain("plain");
    }

    @Test
    @DisplayName("token signing advertises only asymmetric algs — no HS* MAC can ever appear")
    void signingAlgsAreAsymmetricOnly() {
        OidcCapabilities caps = OidcCapabilities.enforced();

        assertThat(caps.idTokenSigningAlgValuesSupported()).containsExactly("EdDSA", "ES256");
        // DPoP proof verification currently accepts ES256 (see NimbusDpopProofValidator); discovery
        // advertises exactly that so it never claims an alg the token endpoint would reject.
        assertThat(caps.dpopSigningAlgValuesSupported()).containsExactly("ES256");
        // Symmetric MACs are unrepresentable in the signing model, so they never leak in.
        assertThat(caps.idTokenSigningAlgValuesSupported())
                .noneMatch(alg -> alg.startsWith("HS"));
        assertThat(caps.dpopSigningAlgValuesSupported())
                .noneMatch(alg -> alg.startsWith("HS"));
    }

    @Test
    @DisplayName("client auth, subject types, scopes and mTLS binding are the enforced set")
    void otherEnforcedMembers() {
        OidcCapabilities caps = OidcCapabilities.enforced();

        assertThat(caps.tokenEndpointAuthMethodsSupported())
                .containsExactly("client_secret_basic", "client_secret_post", "none");
        assertThat(caps.tokenEndpointAuthSigningAlgValuesSupported()).isEmpty();
        assertThat(caps.subjectTypesSupported()).containsExactly("public");
        assertThat(caps.scopesSupported()).containsExactly("openid", "profile", "email");
        assertThat(caps.tlsClientCertificateBoundAccessTokens()).isFalse();
    }

    @Test
    @DisplayName("certificate-bound tokens are advertised only where the certificate is believed")
    void certificateBoundTokensFollowTheTrustSwitch() {
        assertThat(OidcCapabilities.enforced(SecurityProfile.STANDARD, false, true)
                .tlsClientCertificateBoundAccessTokens()).isTrue();
    }

    @Test
    @DisplayName("private_key_jwt is offered with the grant that accepts it, never tls_client_auth")
    void clientAuthMethodsAreExactlyTheImplementedOnes() {
        OidcCapabilities caps = OidcCapabilities.enforced(true);

        assertThat(caps.tokenEndpointAuthMethodsSupported())
                .containsExactly("client_secret_basic", "client_secret_post", "private_key_jwt", "none")
                .doesNotContain("tls_client_auth", "self_signed_tls_client_auth", "client_secret_jwt");
        assertThat(caps.tokenEndpointAuthSigningAlgValuesSupported())
                .containsExactly("ES256", "PS256", "RS256")
                .noneMatch(alg -> alg.startsWith("HS") || alg.equals("none"));
    }

    @Test
    @DisplayName("client_secret_post is advertised at the token endpoint, with or without client_credentials")
    void clientSecretPostIsAdvertised() {
        assertThat(OidcCapabilities.enforced(false).tokenEndpointAuthMethodsSupported()).contains("client_secret_post");
        assertThat(OidcCapabilities.enforced(true).tokenEndpointAuthMethodsSupported()).contains("client_secret_post");
    }

    @Test
    @DisplayName("none is advertised exactly while public clients are served")
    void noneFollowsPublicClients() {
        assertThat(OidcCapabilities.tokenEndpointAuthMethods(false, true))
                .containsExactly("client_secret_basic", "client_secret_post", "none");
        assertThat(OidcCapabilities.tokenEndpointAuthMethods(false, false))
                .containsExactly("client_secret_basic", "client_secret_post");
        assertThat(OidcCapabilities.tokenEndpointAuthMethods(true, false))
                .containsExactly("client_secret_basic", "client_secret_post", "private_key_jwt");
        // The standard profile serves public clients, so its capability set lists none.
        assertThat(OidcCapabilities.enforced(SecurityProfile.STANDARD, false, false)
                .tokenEndpointAuthMethodsSupported()).contains("none");
    }

    @Test
    @DisplayName("revocation and introspection list the methods they verify; only revocation takes none")
    void revocationAndIntrospectionMethods() {
        OidcCapabilities caps = OidcCapabilities.enforced(false);

        assertThat(caps.revocationEndpointAuthMethodsSupported())
                .containsExactly("client_secret_basic", "client_secret_post", "private_key_jwt", "none");
        assertThat(OidcCapabilities.revocationEndpointAuthMethods(false))
                .containsExactly("client_secret_basic", "client_secret_post", "private_key_jwt");
        assertThat(caps.introspectionEndpointAuthMethodsSupported())
                .containsExactly("client_secret_basic", "client_secret_post", "private_key_jwt")
                .doesNotContain("none");
        assertThat(caps.revocationEndpointAuthSigningAlgValuesSupported())
                .isEqualTo(OidcCapabilities.CLIENT_ASSERTION_SIGNING_ALGS);
        assertThat(caps.introspectionEndpointAuthSigningAlgValuesSupported())
                .isEqualTo(OidcCapabilities.CLIENT_ASSERTION_SIGNING_ALGS);
    }

    @Test
    @DisplayName("authorization responses carry iss, so RFC 9207 support is advertised")
    void issParameterIsAdvertised() {
        assertThat(OidcCapabilities.enforced().authorizationResponseIssParameterSupported()).isTrue();
    }

    @Test
    @DisplayName("scopes_supported names only scopes whose claims the ID token can carry, or openid")
    void scopesSupportedHaveTheirClaims() {
        OidcCapabilities caps = OidcCapabilities.enforced();

        assertThat(caps.scopesSupported()).containsExactly("openid", "profile", "email");
        // profile releases name; email releases email and email_verified (OIDC Core §5.4).
        assertThat(caps.claimsSupported()).contains("name", "email", "email_verified");
    }

    @Test
    @DisplayName("a realm's capability set publishes its scope catalogue, and nothing else changes")
    void forRealmPublishesTheCatalogue() {
        OidcCapabilities caps = OidcCapabilities.enforced(true);

        OidcCapabilities realm = caps.forRealm(ScopeCatalogue.declared(List.of("openid", "orders.read")));

        assertThat(realm.scopesSupported()).containsExactly("openid", "orders.read");
        assertThat(realm.grantTypesSupported()).isEqualTo(caps.grantTypesSupported());
        assertThat(realm.claimsSupported()).isEqualTo(caps.claimsSupported());
        assertThat(caps.forRealm(ScopeCatalogue.NOT_DECLARED)).isEqualTo(caps);
    }
}
