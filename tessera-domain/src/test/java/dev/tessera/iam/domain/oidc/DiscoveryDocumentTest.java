package dev.tessera.iam.domain.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("DiscoveryDocument — generated from the enforced capability set")
class DiscoveryDocumentTest {

    private static final String ISSUER = "https://issuer.example";

    @Test
    @DisplayName("forIssuer builds issuer-relative endpoint URLs")
    void issuerRelativeEndpoints() {
        DiscoveryDocument doc =
                DiscoveryDocument.forIssuer(ISSUER, OidcCapabilities.enforced());

        assertThat(doc.issuer()).isEqualTo(ISSUER);
        assertThat(doc.jwksUri()).isEqualTo(ISSUER + "/jwks");
        assertThat(doc.authorizationEndpoint()).isEqualTo(ISSUER + "/authorize");
        assertThat(doc.tokenEndpoint()).isEqualTo(ISSUER + "/token");
        assertThat(doc.endSessionEndpoint()).isEqualTo(ISSUER + "/end_session");
        assertThat(doc.revocationEndpoint()).isEqualTo(ISSUER + "/revoke");
        assertThat(doc.introspectionEndpoint()).isEqualTo(ISSUER + "/introspect");
    }

    @Test
    @DisplayName("no userinfo_endpoint is advertised while no UserInfo resource serves one")
    void advertisesNoUserinfoEndpoint() {
        // "Discovery never lies". userinfo_endpoint is OPTIONAL metadata in
        // OIDC Discovery 1.0 §3; this server serves no UserInfo resource, so the document
        // must have no such member at all. The record simply has no component for it, so
        // this test is the standing statement of WHY, and the compiler is the guard: adding
        // the member back without an endpoint to serve it would not compile past this.
        assertThat(DiscoveryDocument.class.getRecordComponents())
                .extracting(java.lang.reflect.RecordComponent::getName)
                .doesNotContain("userinfoEndpoint");
    }

    @Test
    @DisplayName("a trailing slash on the issuer does not produce a double slash in endpoints")
    void trailingSlashIssuer() {
        DiscoveryDocument doc =
                DiscoveryDocument.forIssuer(ISSUER + "/", OidcCapabilities.enforced());

        assertThat(doc.issuer()).isEqualTo(ISSUER + "/");
        assertThat(doc.jwksUri()).isEqualTo(ISSUER + "/jwks");
        assertThat(doc.tokenEndpoint()).isEqualTo(ISSUER + "/token");
    }

    @Test
    @DisplayName("capability values are copied verbatim from the capability set")
    void copiesCapabilityValues() {
        OidcCapabilities caps = OidcCapabilities.enforced();
        DiscoveryDocument doc = DiscoveryDocument.forIssuer(ISSUER, caps);

        assertThat(doc.responseTypesSupported()).isEqualTo(caps.responseTypesSupported());
        assertThat(doc.grantTypesSupported()).isEqualTo(caps.grantTypesSupported());
        assertThat(doc.codeChallengeMethodsSupported())
                .isEqualTo(caps.codeChallengeMethodsSupported());
        assertThat(doc.tokenEndpointAuthMethodsSupported())
                .isEqualTo(caps.tokenEndpointAuthMethodsSupported());
        assertThat(doc.tokenEndpointAuthSigningAlgValuesSupported())
                .isEqualTo(caps.tokenEndpointAuthSigningAlgValuesSupported());
        assertThat(doc.subjectTypesSupported()).isEqualTo(caps.subjectTypesSupported());
        assertThat(doc.idTokenSigningAlgValuesSupported())
                .isEqualTo(caps.idTokenSigningAlgValuesSupported());
        assertThat(doc.dpopSigningAlgValuesSupported())
                .isEqualTo(caps.dpopSigningAlgValuesSupported());
        assertThat(doc.scopesSupported()).isEqualTo(caps.scopesSupported());
        assertThat(doc.tlsClientCertificateBoundAccessTokens())
                .isEqualTo(caps.tlsClientCertificateBoundAccessTokens());
        assertThat(doc.revocationEndpointAuthMethodsSupported())
                .isEqualTo(caps.revocationEndpointAuthMethodsSupported());
        assertThat(doc.revocationEndpointAuthSigningAlgValuesSupported())
                .isEqualTo(caps.revocationEndpointAuthSigningAlgValuesSupported());
        assertThat(doc.introspectionEndpointAuthMethodsSupported())
                .isEqualTo(caps.introspectionEndpointAuthMethodsSupported());
        assertThat(doc.introspectionEndpointAuthSigningAlgValuesSupported())
                .isEqualTo(caps.introspectionEndpointAuthSigningAlgValuesSupported());
        assertThat(doc.authorizationResponseIssParameterSupported())
                .isEqualTo(caps.authorizationResponseIssParameterSupported());
    }

    @Test
    @DisplayName("a blank issuer is rejected")
    void blankIssuerRejected() {
        OidcCapabilities caps = OidcCapabilities.enforced();
        assertThatThrownBy(() -> DiscoveryDocument.forIssuer("  ", caps))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DiscoveryDocument.forIssuer(null, caps))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
