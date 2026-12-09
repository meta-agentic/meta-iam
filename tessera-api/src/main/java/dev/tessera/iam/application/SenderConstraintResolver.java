// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.application;

import dev.tessera.iam.application.port.out.DpopProofValidatorPort;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Event;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Grant;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort.Kind;
import dev.tessera.iam.domain.authcode.AuthorizationError;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.SenderBinding;
import dev.tessera.iam.domain.client.SenderBinding.Decision;
import dev.tessera.iam.domain.client.SenderBinding.Refusal;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import dev.tessera.iam.domain.token.Confirmation;
import io.smallrye.mutiny.Uni;
import java.time.Instant;

/**
 * Applies {@link SenderBinding#decide} on a mint path: validates the DPoP proof when the decision
 * asks for one, and records the events of ADR-IAM-009 D1 consequence 3. The authorization-code and
 * {@code client_credentials} grants share this instance, so they bind the same way.
 */
public final class SenderConstraintResolver {

    /** OAuth {@code token_type} for a DPoP-bound token (RFC 9449 §5). */
    static final String TOKEN_TYPE_DPOP = "DPoP";
    /** OAuth {@code token_type} for an unbound or certificate-bound token (RFC 6750, RFC 8705). */
    static final String TOKEN_TYPE_BEARER = "Bearer";
    /** RFC 9449 §4.2: the token endpoint binds proofs to the POST method. */
    private static final String DPOP_HTM = "POST";

    private final DpopProofValidatorPort dpop;
    private final SenderConstraintEventPort events;
    private final String tokenEndpoint;
    private final SenderBinding.Deployment deployment;

    /**
     * @param dpop          validates a DPoP proof (never {@code null})
     * @param events        records the sender-constraint events (never {@code null})
     * @param tokenEndpoint the configured token endpoint a proof's {@code htu} must equal (never blank)
     * @param deployment    whether certificates are believed and unbound clients allowed (never {@code null})
     */
    public SenderConstraintResolver(
            DpopProofValidatorPort dpop,
            SenderConstraintEventPort events,
            String tokenEndpoint,
            SenderBinding.Deployment deployment) {
        if (dpop == null || events == null || deployment == null) {
            throw new IllegalArgumentException("dpop, events and deployment must not be null");
        }
        if (tokenEndpoint == null || tokenEndpoint.isBlank()) {
            throw new IllegalArgumentException("tokenEndpoint must not be blank");
        }
        this.dpop = dpop;
        this.events = events;
        this.tokenEndpoint = tokenEndpoint;
        this.deployment = deployment;
    }

    /** How the token is bound, or why none is issued. */
    public sealed interface Resolution permits Resolution.Bound, Resolution.Refused {

        /**
         * @param cnf       the confirmation, or {@code null} for an unbound token
         * @param tokenType the {@code token_type} the response names
         */
        record Bound(Confirmation cnf, String tokenType) implements Resolution {

            /** Whether the token carries no {@code cnf}. */
            public boolean unbound() {
                return cnf == null;
            }
        }

        /**
         * @param error       the OAuth error
         * @param description the {@code error_description}
         */
        record Refused(AuthorizationError error, String description) implements Resolution {
        }
    }

    /**
     * The request whose token is being bound.
     *
     * @param realm          the realm (never {@code null})
     * @param clientId       the wire {@code client_id} (never {@code null})
     * @param grant          the grant (never {@code null})
     * @param profile        the tenant's profile (never {@code null})
     * @param client         the authenticated client (never {@code null})
     * @param dpopProof      the {@code DPoP} header, or {@code null}
     * @param certThumbprint the {@code x5t#S256} of a believed client certificate, or {@code null}
     * @param now            the current instant (never {@code null})
     */
    public record Request(
            RealmKey realm,
            String clientId,
            Grant grant,
            SecurityProfile profile,
            Client client,
            String dpopProof,
            String certThumbprint,
            Instant now) {

        public Request {
            if (realm == null || clientId == null || grant == null || profile == null || client == null
                    || now == null) {
                throw new IllegalArgumentException("realm, clientId, grant, profile, client and now must not be null");
            }
        }

        private boolean proofPresented() {
            return dpopProof != null && !dpopProof.isBlank();
        }
    }

    /**
     * Decides and, for a {@code dpop} client, validates the proof. Every refusal is recorded; an
     * unbound token is recorded by {@link #issued} once it is minted.
     *
     * @param request the request (never {@code null})
     * @return the resolution; a failed proof validation fails the {@code Uni}
     */
    public Uni<Resolution> resolve(Request request) {
        if (request == null) {
            throw new IllegalArgumentException("request must not be null");
        }
        Decision decision = SenderBinding.decide(request.profile(), request.client(), deployment,
                new SenderBinding.Presented(request.proofPresented(), request.certThumbprint()));
        return switch (decision) {
            case Decision.ProveDpop ignored -> dpop.validate(new DpopProofValidatorPort.Request(
                            request.dpopProof(), DPOP_HTM, tokenEndpoint, request.now()))
                    .map(result -> switch (result) {
                        case DpopProofValidatorPort.Result.Valid valid ->
                                new Resolution.Bound(new Confirmation.DpopJkt(valid.jkt()), TOKEN_TYPE_DPOP);
                        case DpopProofValidatorPort.Result.Invalid invalid ->
                                refuse(request, Refusal.INVALID_DPOP_PROOF);
                    });
            case Decision.BindCertificate certificate -> Uni.createFrom().item(new Resolution.Bound(
                    new Confirmation.MtlsX5tS256(certificate.thumbprint()), TOKEN_TYPE_BEARER));
            case Decision.Unbound ignored -> Uni.createFrom().item(new Resolution.Bound(null, TOKEN_TYPE_BEARER));
            case Decision.Refused refused -> Uni.createFrom().item(refuse(request, refused.refusal()));
        };
    }

    /**
     * Records a minted token: an unbound one is counted, and a refresh family created for it is
     * recorded too. A bound one records nothing.
     *
     * @param request       the request the token was minted on (never {@code null})
     * @param bound         how it was bound (never {@code null})
     * @param familyCreated whether a refresh family was created with it
     */
    public void issued(Request request, Resolution.Bound bound, boolean familyCreated) {
        if (!bound.unbound()) {
            return;
        }
        record(request, Kind.UNBOUND_ISSUED);
        if (familyCreated) {
            record(request, Kind.UNBOUND_FAMILY);
        }
    }

    private Resolution refuse(Request request, Refusal refusal) {
        record(request, switch (refusal) {
            case MISSING_DPOP_PROOF, INVALID_DPOP_PROOF, MISSING_CERTIFICATE -> Kind.BINDING_MISMATCH;
            case CERTIFICATE_NOT_BELIEVED -> Kind.CERTIFICATE_NOT_BELIEVED;
            case UNBOUND_NOT_ALLOWED -> Kind.UNBOUND_REFUSED;
        });
        return new Resolution.Refused(refusal.error(), refusal.description());
    }

    private void record(Request request, Kind kind) {
        String thumbprint = request.certThumbprint() == null || request.certThumbprint().isBlank()
                ? null
                : request.certThumbprint();
        events.record(new Event(kind, request.realm(), request.clientId(), request.grant(),
                request.client().senderConstraint(), thumbprint));
    }
}
