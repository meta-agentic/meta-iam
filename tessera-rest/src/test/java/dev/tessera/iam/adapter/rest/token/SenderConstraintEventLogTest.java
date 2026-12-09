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
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

@DisplayName("SenderConstraintEventLog — every event is counted, refusals are warned, and recording never changes the answer")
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

    @ParameterizedTest
    @EnumSource(value = Kind.class, names = {"BINDING_MISMATCH", "CERTIFICATE_NOT_BELIEVED", "UNBOUND_REFUSED"})
    @DisplayName("a refusal is warned with its reason")
    void refusalIsWarned(Kind kind) {
        List<String> warnings = warningsWhile(() -> new SenderConstraintEventLog(e -> { }).record(event(kind)));
        assertThat(warnings).singleElement().asString().contains("reason=" + kind.reason());
    }

    @ParameterizedTest
    @EnumSource(value = Kind.class, names = {"BINDING_MISMATCH", "CERTIFICATE_NOT_BELIEVED", "UNBOUND_REFUSED"})
    @DisplayName("a refusal is still warned when the counter throws")
    void refusalIsWarnedWhenTheCounterThrows(Kind kind) {
        SenderConstraintEventLog log = new SenderConstraintEventLog(e -> {
            throw new IllegalStateException("registry down");
        });
        List<String> warnings = warningsWhile(() -> log.record(event(kind)));
        assertThat(warnings).anySatisfy(w -> assertThat(w).contains("reason=" + kind.reason()));
    }

    /** The WARNING-or-above lines the event log writes while {@code action} runs, formatted. */
    private static List<String> warningsWhile(Runnable action) {
        Logger logger = Logger.getLogger(SenderConstraintEventLog.class.getName());
        List<String> warnings = new ArrayList<>();
        Handler capture = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                    Object[] parameters = record.getParameters();
                    warnings.add(parameters == null ? record.getMessage() : String.format(record.getMessage(), parameters));
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        logger.addHandler(capture);
        try {
            action.run();
        } finally {
            logger.removeHandler(capture);
        }
        return warnings;
    }
}
