// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest.token;

import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Event;

/**
 * The counter of ADR-IAM-009 D1 consequence 3, kept out of this adapter's dependencies as
 * {@code RateLimitMetrics} is: a no-op default here, and a Micrometer implementation in the
 * assembled server that supersedes it.
 */
public interface SenderConstraintMetrics {

    /**
     * Counts one sender-constraint event, tagged by its reason, grant, tenant and client.
     *
     * @param event the event (never {@code null})
     */
    void count(Event event);
}
