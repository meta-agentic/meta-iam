package dev.tessera.iam.application;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.application.port.in.IntrospectUseCase.IntrospectCommand;
import dev.tessera.iam.application.port.in.IntrospectUseCase.IntrospectionResult;
import dev.tessera.iam.application.port.out.RefreshTokenStorePort;
import dev.tessera.iam.application.refresh.RefreshTokenCodec;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ClientId;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.refresh.FamilyId;
import dev.tessera.iam.domain.refresh.RefreshTokenFamily;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.smallrye.mutiny.Uni;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** A refresh token the refresh grant would refuse for {@code grants_valid_after} introspects as inactive (RFC 7662). */
@DisplayName("Introspection of a refresh token against the client's grants_valid_after")
class IntrospectGrantsValidAfterTest {

    private static final RealmKey REALM = new RealmKey(TenantId.generate(), BaselineId.generate());
    private static final ClientId CLIENT = new ClientId(UUID.randomUUID());
    private static final Instant CREATED = Instant.now().minus(Duration.ofMinutes(10));

    private IntrospectionResult introspectWith(Instant grantsValidAfter) {
        FamilyId id = new FamilyId(UUID.randomUUID());
        String secret = UUID.randomUUID().toString().replace("-", "");
        RefreshTokenFamily family = new RefreshTokenFamily(id, REALM, "user-1", CLIENT,
                RefreshTokenCodec.sha256(secret), null, 0, false, CREATED, Instant.now().plus(Duration.ofHours(1)));
        RefreshTokenStorePort store = new RefreshTokenStorePort() {
            @Override public Uni<Void> createFamily(RefreshTokenFamily f) {
                return Uni.createFrom().voidItem();
            }

            @Override public Uni<RefreshConsumeOutcome> consumeAndRotate(FamilyId i, RealmKey r, String h, String n,
                    Instant now, Duration grace, String salt) {
                return Uni.createFrom().nullItem();
            }

            @Override public Uni<Void> revokeFamily(FamilyId i, RealmKey r) {
                return Uni.createFrom().voidItem();
            }

            @Override public Uni<Void> revokeFamiliesOf(RealmKey r, String u, ClientId c, Instant before) {
                return Uni.createFrom().voidItem();
            }

            @Override public Uni<RefreshTokenFamily> find(FamilyId i, RealmKey r) {
                return Uni.createFrom().item(family);
            }
        };
        ConfidentialClient client = new ConfidentialClient(CLIENT, REALM, Set.of(new ClientCredentials()),
                ClientAuthMethod.CLIENT_SECRET_POST, Set.of(), Set.of(), Set.of(), List.of(), Set.of(), null,
                Set.of(), Set.of(), null, SenderConstraint.DPOP, grantsValidAfter);
        return new IntrospectService((realm, key) -> Uni.createFrom().item(client),
                (realm, c, s) -> Uni.createFrom().item(true), (realm, c) -> Uni.createFrom().nullItem(),
                (realm, t, a, b) -> Uni.createFrom().item(false), store,
                (realm, token) -> Uni.createFrom().item(Optional.empty()), Clock.systemUTC(),
                StandardProfiles.CHECK, "https://issuer.test")
                .introspect(new IntrospectCommand(REALM, RefreshTokenCodec.assemble(id, secret), null, "c", "s", null))
                .await().indefinitely();
    }

    @Test
    @DisplayName("a family created before grants_valid_after is inactive")
    void beforeIsInactive() {
        assertThat(introspectWith(CREATED.plusSeconds(1))).isInstanceOf(IntrospectionResult.Inactive.class);
    }

    @Test
    @DisplayName("a family created exactly at grants_valid_after is active")
    void atIsActive() {
        assertThat(introspectWith(CREATED)).isInstanceOf(IntrospectionResult.Active.class);
    }

    @Test
    @DisplayName("a family created after grants_valid_after is active")
    void afterIsActive() {
        assertThat(introspectWith(CREATED.minusSeconds(1))).isInstanceOf(IntrospectionResult.Active.class);
    }

    @Test
    @DisplayName("a client with no grants_valid_after refuses no family on that ground")
    void noneIsActive() {
        assertThat(introspectWith(null)).isInstanceOf(IntrospectionResult.Active.class);
    }
}
