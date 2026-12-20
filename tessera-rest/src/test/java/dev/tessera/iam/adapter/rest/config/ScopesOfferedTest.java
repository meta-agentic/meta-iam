package dev.tessera.iam.adapter.rest.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("iam.oidc.scopes-offered — the installation's scope set")
class ScopesOfferedTest {

    @Test
    @DisplayName("unset declares no installation set, so nothing changes")
    void unsetDeclaresNone() {
        assertThat(ScopesOffered.parse(Optional.empty())).isEqualTo(ScopeCatalogue.NOT_DECLARED);
    }

    @Test
    @DisplayName("a list of scope tokens holding openid is the installation set")
    void declared() {
        assertThat(ScopesOffered.parse(Optional.of(List.of("openid", "email", "orders.read"))).published())
                .containsExactly("openid", "email", "orders.read");
    }

    @ParameterizedTest
    @ValueSource(strings = {"two words", "quo\"te", "back\\\\slash", "caf\u00e9"})
    @DisplayName("a value that is not an RFC 6749 §3.3 scope token refuses to boot")
    void refusesANonScopeToken(String value) {
        assertThatThrownBy(() -> ScopesOffered.parse(Optional.of(List.of("openid", value))))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("iam.oidc.scopes-offered").hasMessageContaining("RFC 6749");
    }

    @Test
    @DisplayName("a set without openid refuses to boot: openid is always offered")
    void refusesWithoutOpenid() {
        assertThatThrownBy(() -> ScopesOffered.parse(Optional.of(List.of("email"))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("openid");
    }
}
