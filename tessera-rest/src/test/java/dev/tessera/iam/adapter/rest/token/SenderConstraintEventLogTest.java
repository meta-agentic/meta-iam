// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest.token;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Event;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Grant;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Kind;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.BaselineId;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.TenantId;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@DisplayName("SenderConstraintEventLog — every event is counted, and recording never changes the answer")
class SenderConstraintEventLogTest {

    private static final RealmKey REALM = new RealmKey(TenantId.generate(), new BaselineId(new UUID(0L, 0L)));

    private static Event event(Kind kind) {
        return new Event(kind, REALM, "web", Grant.AUTHORIZATION_CODE, SenderConstraint.DPOP, null);
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    @DisplayName("each kind is counted once")
    void eachKindIsCounted(Kind kind) {
        List<Event> counted = new ArrayList<>();
        new SenderConstraintEventLog(counted::add).record(event(kind));
        assertThat(counted).containsExactly(event(kind));
    }

    @ParameterizedTest
    @EnumSource(Kind.class)
    @DisplayName("a failing counter does not propagate")
    void failingCounterDoesNotPropagate(Kind kind) {
        SenderConstraintEventLog log = new SenderConstraintEventLog(e -> {
            throw new IllegalStateException("registry down");
        });
        assertThatCode(() -> log.record(event(kind))).doesNotThrowAnyException();
    }
}
