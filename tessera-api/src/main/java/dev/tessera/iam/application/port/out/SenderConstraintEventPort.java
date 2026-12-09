// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.application.port.out;

import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.tenancy.RealmKey;

/**
 * Outbound port for the sender-constraint events of ADR-IAM-009 D1 consequence 3: each is a
 * structured event with the client, realm and grant and no token material, and a counter tagged by
 * client and reason. Alerting on {@link Kind#BINDING_MISMATCH} is how an operator detects a stolen
 * token.
 *
 * <p>The adapter decides how each kind is written: every kind is counted, and every kind except
 * {@link Kind#UNBOUND_ISSUED} is also logged, because logging every unbound issuance would bury the
 * rest. An implementation must not throw: a failure to record never changes the answer.
 */
public interface SenderConstraintEventPort {

    /**
     * Records one event.
     *
     * @param event the event (never {@code null})
     */
    void record(Event event);

    /** What happened. */
    enum Kind {

        /** A token request missed its binding: no proof, an invalid proof, or no certificate. */
        BINDING_MISMATCH("binding_mismatch"),

        /** A client on {@code mtls} where the certificate is not believed. */
        CERTIFICATE_NOT_BELIEVED("certificate_not_believed"),

        /** A client on {@code none} that may not have an unbound token here. */
        UNBOUND_REFUSED("unbound_refused"),

        /** An unbound access token was issued. Counted, not logged. */
        UNBOUND_ISSUED("unbound_issued"),

        /** A refresh family was created for an unbound grant. */
        UNBOUND_FAMILY("unbound_family");

        private final String reason;

        Kind(String reason) {
            this.reason = reason;
        }

        /** The {@code reason} tag and log field. */
        public String reason() {
            return reason;
        }
    }

    /** The grant a token was asked for. */
    enum Grant {

        AUTHORIZATION_CODE("authorization_code"),
        CLIENT_CREDENTIALS("client_credentials");

        private final String wireName;

        Grant(String wireName) {
            this.wireName = wireName;
        }

        /** The {@code grant_type} value. */
        public String wireName() {
            return wireName;
        }
    }

    /**
     * One event.
     *
     * @param kind                 what happened (never {@code null})
     * @param realm                the realm of the request (never {@code null})
     * @param clientId             the wire {@code client_id} (never {@code null})
     * @param grant                the grant (never {@code null})
     * @param expected             the client's registered mode (never {@code null})
     * @param presentedThumbprint  the {@code x5t#S256} of a believed certificate the request presented,
     *                             or {@code null}; a certificate thumbprint is public, never token material
     */
    record Event(
            Kind kind,
            RealmKey realm,
            String clientId,
            Grant grant,
            SenderConstraint expected,
            String presentedThumbprint) {

        public Event {
            if (kind == null || realm == null || clientId == null || grant == null || expected == null) {
                throw new IllegalArgumentException("kind, realm, clientId, grant and expected must not be null");
            }
        }
    }
}
