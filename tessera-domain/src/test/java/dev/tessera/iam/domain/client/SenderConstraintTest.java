// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.domain.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayName("SenderConstraint — a client's mode and which clients may hold it (ADR-IAM-009 D1)")
class SenderConstraintTest {

    private static final RealmKey REALM = new RealmKey(TenantId.generate(), new BaselineId(new UUID(0L, 0L)));

    record Pairing(ClientAuthMethod method, SenderConstraint mode, boolean permitted) {

        @Override
        public String toString() {
            return method + " holding " + mode.wireName() + (permitted ? " is permitted" : " is refused");
        }
    }

    /** Every authentication method against every mode: the refusals the database CHECKs repeat. */
    static Stream<Pairing> pairings() {
        return Stream.of(
                new Pairing(ClientAuthMethod.MTLS, SenderConstraint.MTLS, true),
                new Pairing(ClientAuthMethod.MTLS, SenderConstraint.DPOP, false),
                new Pairing(ClientAuthMethod.MTLS, SenderConstraint.NONE, false),
                new Pairing(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.DPOP, true),
                new Pairing(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.MTLS, true),
                new Pairing(ClientAuthMethod.WORKLOAD_IDENTITY, SenderConstraint.NONE, false),
                new Pairing(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.DPOP, true),
                new Pairing(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.MTLS, true),
                new Pairing(ClientAuthMethod.PRIVATE_KEY_JWT, SenderConstraint.NONE, true),
                new Pairing(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.DPOP, true),
                new Pairing(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.MTLS, true),
                new Pairing(ClientAuthMethod.CLIENT_SECRET_BASIC, SenderConstraint.NONE, true),
                new Pairing(ClientAuthMethod.CLIENT_SECRET_POST, SenderConstraint.DPOP, true),
                new Pairing(ClientAuthMethod.CLIENT_SECRET_POST, SenderConstraint.MTLS, true),
                new Pairing(ClientAuthMethod.CLIENT_SECRET_POST, SenderConstraint.NONE, true));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("pairings")
    @DisplayName("permits")
    void permits(Pairing pairing) {
        assertThat(pairing.mode().permits(pairing.method())).isEqualTo(pairing.permitted());
    }

    @Test
    @DisplayName("the pairings cover every method and mode")
    void pairingsCoverEveryCombination() {
        assertThat(pairings().map(p -> p.method() + "/" + p.mode()).collect(Collectors.toSet()))
                .hasSize(ClientAuthMethod.values().length * SenderConstraint.values().length);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refusedPairings")
    @DisplayName("a confidential client refuses a mode its method may not hold")
    void confidentialClientRefusesForbiddenMode(Pairing pairing) {
        assertThatThrownBy(() -> confidential(pairing.method(), pairing.mode()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    static Stream<Pairing> refusedPairings() {
        return pairings().filter(p -> !p.permitted());
    }

    @ParameterizedTest
    @EnumSource(ClientAuthMethod.class)
    @DisplayName("the default is mtls for an mTLS client and dpop for every other, and is permitted")
    void defaultIsPermitted(ClientAuthMethod method) {
        SenderConstraint mode = SenderConstraint.defaultFor(method);
        assertThat(mode).isEqualTo(method == ClientAuthMethod.MTLS ? SenderConstraint.MTLS : SenderConstraint.DPOP);
        assertThat(confidential(method, mode).senderConstraint()).isEqualTo(mode);
    }

    @Test
    @DisplayName("a confidential client without a mode is refused")
    void confidentialClientRequiresAMode() {
        assertThatThrownBy(() -> confidential(ClientAuthMethod.PRIVATE_KEY_JWT, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @EnumSource(SenderConstraint.class)
    @DisplayName("the wire name parses back to its mode")
    void wireNameRoundTrips(SenderConstraint mode) {
        assertThat(SenderConstraint.fromWireName(mode.wireName())).isEqualTo(mode);
    }

    @ParameterizedTest
    @ValueSource(strings = {"DPOP", "bearer", "", " dpop"})
    @DisplayName("an unknown or differently written name is refused")
    void unknownNameIsRefused(String name) {
        assertThatThrownBy(() -> SenderConstraint.fromWireName(name)).isInstanceOf(IllegalArgumentException.class);
    }

    private static ConfidentialClient confidential(ClientAuthMethod method, SenderConstraint mode) {
        return new ConfidentialClient(new ClientId(UUID.randomUUID()), REALM, Set.of(new ClientCredentials()), method,
                Set.of(), Set.of(), Set.of(), List.of(), Set.of(), null, Set.of(), Set.of(), null, mode);
    }
}
