package dev.tessera.iam.domain.tenancy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("ScopeCatalogue — a realm's scope values")
class ScopeCatalogueTest {

    @Test
    @DisplayName("a realm with no declared catalogue publishes the server-wide default and bounds nothing")
    void notDeclared() {
        ScopeCatalogue none = ScopeCatalogue.fromStored(null);

        assertThat(none).isEqualTo(ScopeCatalogue.NOT_DECLARED);
        assertThat(none.isDeclared()).isFalse();
        assertThat(none.published()).containsExactly("openid", "profile", "email");
        assertThat(none.permits("orders.read")).isTrue();
        assertThat(none.permitsAll(List.of("openid", "anything"))).isTrue();
    }

    @Test
    @DisplayName("a declared catalogue publishes its values in order and permits only them")
    void declared() {
        ScopeCatalogue catalogue = ScopeCatalogue.fromStored(" openid  orders.read\temail ");

        assertThat(catalogue.isDeclared()).isTrue();
        assertThat(catalogue.published()).containsExactly("openid", "orders.read", "email");
        assertThat(catalogue.permits("orders.read")).isTrue();
        assertThat(catalogue.permits("profile")).isFalse();
        assertThat(catalogue.permitsAll(List.of("openid", "email"))).isTrue();
        assertThat(catalogue.permitsAll(List.of("openid", "profile"))).isFalse();
        assertThat(catalogue).isEqualTo(ScopeCatalogue.declared(List.of("openid", "orders.read", "email", "openid")));
    }

    @Test
    @DisplayName("a declared catalogue holds openid, the scope an OpenID Provider supports")
    void holdsOpenid() {
        assertThatThrownBy(() -> ScopeCatalogue.declared(List.of("orders.read")))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("openid");
        assertThatThrownBy(() -> ScopeCatalogue.declared(List.of()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ScopeCatalogue.fromStored("  "))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"has space", "quote\"d", "back\\slash", "", "caf\u00e9"})
    @DisplayName("a value that is not an RFC 6749 §3.3 scope token is refused")
    void refusesNonScopeTokens(String value) {
        assertThat(ScopeCatalogue.isScopeToken(value)).isFalse();
        assertThatThrownBy(() -> ScopeCatalogue.declared(List.of("openid", value)))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("RFC 6749");
    }

    @Test
    @DisplayName("a registered tenant declares no catalogue unless one is given")
    void registeredTenantDefault() {
        RegisteredTenant tenant = new RegisteredTenant(TenantId.generate(), SecurityProfile.STANDARD, TenantStatus.ACTIVE);

        assertThat(tenant.scopes()).isEqualTo(ScopeCatalogue.NOT_DECLARED);
        assertThatThrownBy(() -> new RegisteredTenant(
                TenantId.generate(), SecurityProfile.STANDARD, TenantStatus.ACTIVE, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("an inner level only narrows the outer one; a level with none narrows nothing")
    void narrowedBy() {
        ScopeCatalogue instance = ScopeCatalogue.declared(List.of("openid", "profile", "orders.read"));
        ScopeCatalogue tenant = ScopeCatalogue.declared(List.of("orders.read", "openid", "billing.read"));

        assertThat(instance.narrowedBy(tenant).published()).containsExactly("openid", "orders.read");
        assertThat(instance.narrowedBy(ScopeCatalogue.NOT_DECLARED)).isEqualTo(instance);
        assertThat(ScopeCatalogue.NOT_DECLARED.narrowedBy(tenant)).isEqualTo(tenant);
        assertThat(ScopeCatalogue.NOT_DECLARED.narrowedBy(ScopeCatalogue.NOT_DECLARED))
                .isEqualTo(ScopeCatalogue.NOT_DECLARED);
        assertThat(instance.narrowedBy(tenant).permits("billing.read")).isFalse();
    }
}
