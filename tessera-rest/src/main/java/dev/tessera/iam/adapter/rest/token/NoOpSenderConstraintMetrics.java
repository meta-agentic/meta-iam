// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest.token;

import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Event;
import io.quarkus.arc.DefaultBean;
import jakarta.enterprise.context.ApplicationScoped;

/** The default when no metrics stack is present; the assembled server supersedes it. */
@ApplicationScoped
@DefaultBean
class NoOpSenderConstraintMetrics implements SenderConstraintMetrics {

    @Override
    public void count(Event event) {
        // Intentionally empty: counted only when the observability adapter is present.
    }
}
