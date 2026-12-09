// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.persistence.bootstrap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.SenderConstraint;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("First boot — the declared sender constraint is checked at startup (ADR-IAM-009 D1)")
class FirstBootSenderConstraintTest {

    record Declared(String senderConstraint) implements BootstrapConfig.Client {

        @Override
        public Optional<String> id() {
            return Optional.of("web");
        }

        @Override
        public Optional<String> secret() {
            return Optional.of("s3cret");
        }

        @Override
        public Optional<List<String>> redirectUris() {
            return Optional.empty();
        }

        @Override
        public Optional<List<String>> postLogoutRedirectUris() {
            return Optional.empty();
        }

        @Override
        public ClientAuthMethod authMethod() {
            return ClientAuthMethod.CLIENT_SECRET_BASIC;
        }

        @Override
        public Optional<String> signInTheme() {
            return Optional.empty();
        }

        @Override
        public Optional<List<String>> userScopes() {
            return Optional.empty();
        }

        @Override
        public List<String> grants() {
            return List.of("authorization_code");
        }
    }

    @Test
    @DisplayName("dpop is registered as dpop")
    void dpopIsAccepted() {
        assertThat(FirstBootProvisioner.declaredSenderConstraint(new Declared("dpop"), false))
                .isEqualTo(SenderConstraint.DPOP);
    }

    @Test
    @DisplayName("none is accepted while unbound clients are allowed")
    void noneIsAcceptedWhereAllowed() {
        assertThat(FirstBootProvisioner.declaredSenderConstraint(new Declared("none"), true))
                .isEqualTo(SenderConstraint.NONE);
    }

    @Test
    @DisplayName("none fails startup while unbound clients are not allowed")
    void noneFailsStartupWhereNotAllowed() {
        assertThatThrownBy(() -> FirstBootProvisioner.declaredSenderConstraint(new Declared("none"), false))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("iam.security.allow-unbound-clients");
    }

    @Test
    @DisplayName("mtls fails startup: first boot is single-tenant, where no certificate is believed")
    void mtlsFailsStartup() {
        assertThatThrownBy(() -> FirstBootProvisioner.declaredSenderConstraint(new Declared("mtls"), true))
                .isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"DPOP", "bearer", ""})
    @DisplayName("an unknown mode fails startup")
    void unknownFailsStartup(String declared) {
        assertThatThrownBy(() -> FirstBootProvisioner.declaredSenderConstraint(new Declared(declared), true))
                .isInstanceOf(IllegalStateException.class);
    }
}
