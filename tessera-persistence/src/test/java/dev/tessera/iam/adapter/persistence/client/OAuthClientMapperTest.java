package dev.tessera.iam.adapter.persistence.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.adapter.persistence.entity.ClientType;
import dev.tessera.iam.adapter.persistence.entity.OAuthClientEntity;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.PublicClient;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.grant.AuthorizationCode;
import dev.tessera.iam.domain.client.grant.RefreshToken;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@DisplayName("OAuthClientMapper — entity → domain Client")
class OAuthClientMapperTest {

    private static OAuthClientEntity entity(ClientType type, String authMethod, String grants) {
        OAuthClientEntity e = new OAuthClientEntity();
        e.id = UUID.randomUUID();
        e.tenantId = UUID.randomUUID();
        e.baselineId = new UUID(0L, 0L);
        e.clientKey = "client-key";
        e.clientType = type;
        e.authMethod = authMethod;
        e.senderConstraint = "MTLS".equals(authMethod) ? "mtls" : "dpop";
        e.allowedGrants = grants;
        e.createdAt = Instant.EPOCH;
        return e;
    }

    @Test
    @DisplayName("confidential entity maps to a ConfidentialClient with its auth method and grants")
    void mapsConfidential() {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC",
                "authorization_code,refresh_token");
        Client client = OAuthClientMapper.toDomain(e);
        assertThat(client).isInstanceOfSatisfying(ConfidentialClient.class, c -> {
            assertThat(c.id().value()).isEqualTo(e.id);
            assertThat(c.realm().tenant().value()).isEqualTo(e.tenantId);
            assertThat(c.authMethod()).isEqualTo(ClientAuthMethod.CLIENT_SECRET_BASIC);
            assertThat(c.allowedGrants())
                    .containsExactlyInAnyOrder(new AuthorizationCode(), new RefreshToken());
        });
    }

    @Test
    @DisplayName("a stored grants_valid_after reaches a confidential client")
    void mapsGrantsValidAfterOnConfidential() {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC", "authorization_code");
        e.grantsValidAfter = Instant.parse("2026-12-09T08:00:00Z");
        assertThat(OAuthClientMapper.toDomain(e).grantsValidAfter()).isEqualTo(e.grantsValidAfter);
    }

    @Test
    @DisplayName("a stored grants_valid_after reaches a public client")
    void mapsGrantsValidAfterOnPublic() {
        OAuthClientEntity e = entity(ClientType.PUBLIC, null, "authorization_code");
        e.grantsValidAfter = Instant.parse("2026-12-09T08:00:00Z");
        assertThat(OAuthClientMapper.toDomain(e).grantsValidAfter()).isEqualTo(e.grantsValidAfter);
    }

    @Test
    @DisplayName("no stored grants_valid_after is none on the client")
    void noGrantsValidAfterIsNull() {
        assertThat(OAuthClientMapper.toDomain(entity(ClientType.PUBLIC, null, "authorization_code"))
                .grantsValidAfter()).isNull();
    }

    @Test
    @DisplayName("public entity maps to a PublicClient")
    void mapsPublic() {
        Client client = OAuthClientMapper.toDomain(entity(ClientType.PUBLIC, null, "authorization_code"));
        assertThat(client).isInstanceOf(PublicClient.class);
    }

    @Test
    @DisplayName("the sign-in theme maps for both kinds, and is absent when the row names none")
    void mapsSignInTheme() {
        OAuthClientEntity confidential = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC", "authorization_code");
        confidential.signInTheme = "acme";
        OAuthClientEntity pub = entity(ClientType.PUBLIC, null, "authorization_code");
        pub.signInTheme = "zenith";
        assertThat(OAuthClientMapper.toDomain(confidential).signInTheme().value()).isEqualTo("acme");
        assertThat(OAuthClientMapper.toDomain(pub).signInTheme().value()).isEqualTo("zenith");
        assertThat(OAuthClientMapper.toDomain(entity(ClientType.PUBLIC, null, "authorization_code")).signInTheme())
                .isNull();
    }

    @Test
    @DisplayName("user scopes map for both kinds from the whitespace list, and are empty when the row names none")
    void userScopesMap() {
        OAuthClientEntity confidential = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC", "authorization_code");
        confidential.userScopes = "profile  offline_access";
        OAuthClientEntity pub = entity(ClientType.PUBLIC, null, "authorization_code");
        pub.userScopes = "email";
        assertThat(OAuthClientMapper.toDomain(confidential).userScopes()).containsExactly("profile", "offline_access");
        assertThat(OAuthClientMapper.toDomain(pub).userScopes()).containsExactly("email");
        assertThat(OAuthClientMapper.toDomain(entity(ClientType.PUBLIC, null, "authorization_code")).userScopes())
                .isEmpty();
    }

    @Test
    @DisplayName("a corrupt theme name fails loudly (bad registry data)")
    void corruptSignInThemeRejected() {
        OAuthClientEntity e = entity(ClientType.PUBLIC, null, "authorization_code");
        e.signInTheme = "../acme";
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a confidential client with no auth method is rejected (bad registry data)")
    void confidentialWithoutAuthMethodRejected() {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, null, "authorization_code");
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e))
                .isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @EnumSource(SenderConstraint.class)
    @DisplayName("a secret client's stored mode maps to its mode")
    void mapsSenderConstraint(SenderConstraint mode) {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC", "authorization_code");
        e.senderConstraint = mode.wireName();
        assertThat(OAuthClientMapper.toDomain(e).senderConstraint()).isEqualTo(mode);
    }

    @Test
    @DisplayName("a public client maps as dpop")
    void publicClientIsDpop() {
        assertThat(OAuthClientMapper.toDomain(entity(ClientType.PUBLIC, null, "authorization_code")).senderConstraint())
                .isEqualTo(SenderConstraint.DPOP);
    }

    @Test
    @DisplayName("a missing mode fails loudly rather than defaulting (bad registry data)")
    void missingSenderConstraintRejected() {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC", "authorization_code");
        e.senderConstraint = null;
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("an unknown mode fails loudly (bad registry data)")
    void unknownSenderConstraintRejected() {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, "CLIENT_SECRET_BASIC", "authorization_code");
        e.senderConstraint = "bearer";
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a public client stored as none fails loudly (bad registry data)")
    void unboundPublicClientRejected() {
        OAuthClientEntity e = entity(ClientType.PUBLIC, null, "authorization_code");
        e.senderConstraint = "none";
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("an mTLS-authenticated client stored as dpop fails loudly (bad registry data)")
    void mtlsClientOnDpopRejected() {
        OAuthClientEntity e = entity(ClientType.CONFIDENTIAL, "MTLS", "client_credentials");
        e.senderConstraint = "dpop";
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("an unknown grant_type token is rejected (bad registry data)")
    void unknownGrantRejected() {
        OAuthClientEntity e = entity(ClientType.PUBLIC, null, "authorization_code,implicit");
        assertThatThrownBy(() -> OAuthClientMapper.toDomain(e))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("redirect URIs parse from whitespace-separated text; null/blank yields an empty set")
    void mapsRedirectUris() {
        OAuthClientEntity e = entity(ClientType.PUBLIC, null, "authorization_code");
        e.redirectUris = "https://a.example/cb\n  https://b.example/cb ";
        assertThat(OAuthClientMapper.toDomain(e).redirectUris())
                .containsExactly("https://a.example/cb", "https://b.example/cb");

        OAuthClientEntity none = entity(ClientType.PUBLIC, null, "authorization_code");
        assertThat(OAuthClientMapper.toDomain(none).redirectUris()).isEmpty();
    }
}
