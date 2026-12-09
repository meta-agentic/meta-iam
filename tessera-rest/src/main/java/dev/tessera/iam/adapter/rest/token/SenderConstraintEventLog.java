// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest.token;

import dev.tessera.iam.application.port.out.SenderConstraintEventPort;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

/**
 * Writes the sender-constraint events of ADR-IAM-009 D1 consequence 3 to the server log, as other
 * token-path security events are until the audit log has a caller there, and counts each one.
 *
 * <p>Each line carries the reason, grant, realm, client, the client's registered mode and the
 * thumbprint of a believed certificate the request presented; never a token, a proof or a secret.
 * A refusal is a warning, because a binding mismatch is what a stolen token looks like. A refresh
 * family created for an unbound grant is information. An unbound issuance is only counted, because
 * logging every one would bury the rest.
 */
@ApplicationScoped
public class SenderConstraintEventLog implements SenderConstraintEventPort {

    private static final Logger LOG = Logger.getLogger(SenderConstraintEventLog.class);

    private final SenderConstraintMetrics metrics;

    @Inject
    public SenderConstraintEventLog(SenderConstraintMetrics metrics) {
        this.metrics = metrics;
    }

    @Override
    public void record(Event event) {
        // The log line and the counter fail independently: a broken meter registry must not hide
        // a refusal, and neither ever changes the answer the token endpoint gives.
        try {
            log(event);
        } catch (RuntimeException failure) {
            LOG.warnf(failure, "sender constraint event %s not logged", event.kind().reason());
        }
        try {
            metrics.count(event);
        } catch (RuntimeException failure) {
            LOG.warnf(failure, "sender constraint event %s not counted", event.kind().reason());
        }
    }

    private static void log(Event event) {
        Logger.Level level = switch (event.kind()) {
            case BINDING_MISMATCH, CERTIFICATE_NOT_BELIEVED, UNBOUND_REFUSED -> Logger.Level.WARN;
            case UNBOUND_FAMILY -> Logger.Level.INFO;
            case UNBOUND_ISSUED -> null;
        };
        if (level != null) {
            LOG.logf(level,
                    "sender constraint: reason=%s grant=%s tenant=%s baseline=%s client_id=%s expected=%s presented_x5t=%s",
                    event.kind().reason(), event.grant().wireName(), event.realm().tenant().value(),
                    event.realm().baseline().value(), event.clientId(), event.expected().wireName(),
                    event.presentedThumbprint() == null ? "none" : event.presentedThumbprint());
        }
    }
}
