// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.launcher.observability;

import dev.tessera.iam.adapter.rest.token.SenderConstraintMetrics;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Event;
import dev.tessera.observability.metrics.IamMetrics;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

/**
 * Micrometer-backed {@link SenderConstraintMetrics}: the counter {@code iam.token.sender_constraint}
 * (Prometheus: {@code iam_token_sender_constraint_total}), tagged {@code reason}, {@code grant},
 * {@code tenant} and {@code client} (ADR-IAM-009 D1 consequence 3). The client tag is the
 * registered {@code client_id}, so its cardinality is bounded by registration, never by a request.
 * Alerting on {@code reason="binding_mismatch"} is the operator's detection of a stolen token.
 */
@ApplicationScoped
public class MicrometerSenderConstraintMetrics implements SenderConstraintMetrics {

    private final IamMetrics metrics;

    @Inject
    public MicrometerSenderConstraintMetrics(IamMetrics metrics) {
        this.metrics = metrics;
    }

    @Override
    public void count(Event event) {
        metrics.increment("token", "sender_constraint",
                "reason", event.kind().reason(),
                "grant", event.grant().wireName(),
                "tenant", event.realm().tenant().value().toString(),
                "client", event.clientId());
    }
}
