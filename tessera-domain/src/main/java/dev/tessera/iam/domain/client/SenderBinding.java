// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.domain.client;

import dev.tessera.iam.domain.authcode.AuthorizationError;
import dev.tessera.iam.domain.tenancy.SecurityProfile;

/**
 * The one function that decides how an access token is bound (ADR-IAM-009 D1, its rule table):
 * from the tenant's profile, the client's registered mode, what the deployment believes and allows,
 * and what the request presented. Every grant that mints an access token asks it before minting, so
 * the grants cannot disagree.
 *
 * <p>The client's mode decides, never the request:
 * <ul>
 *   <li>{@link SenderConstraint#DPOP}: a proof is required, and a presented certificate is ignored;</li>
 *   <li>{@link SenderConstraint#MTLS}: usable only where the certificate is believed, then the
 *       certificate is required, and a presented DPoP proof is ignored;</li>
 *   <li>{@link SenderConstraint#NONE}: an unbound token, only for a confidential client that may
 *       hold it, under {@code standard}, while the deployment allows unbound clients; a presented
 *       proof is ignored.</li>
 * </ul>
 * Pure: the proof itself is validated afterwards, by the caller, only when the decision is
 * {@link Decision.ProveDpop}.
 */
public final class SenderBinding {

    private SenderBinding() {
    }

    /**
     * What the deployment states, the same for every tenant it serves.
     *
     * @param certificatesBelieved  whether the client-certificate header is believed: the trust
     *                              switch is on and the deployment is not single-tenant
     * @param unboundClientsAllowed {@code iam.security.allow-unbound-clients}
     */
    public record Deployment(boolean certificatesBelieved, boolean unboundClientsAllowed) {
    }

    /**
     * The one rule for whether the client-certificate header is believed: the trust switch is on
     * and the deployment is not single-tenant, where nothing is known to strip the header. The
     * token endpoint, discovery and the operator's declaration all use it, so they cannot drift.
     *
     * @param trustHeader  {@code iam.client-certificate.trust-header}
     * @param singleTenant whether {@code iam.tenancy.fixed-tenant} is set
     */
    public static boolean certificatesBelieved(boolean trustHeader, boolean singleTenant) {
        return trustHeader && !singleTenant;
    }

    /**
     * What the token request presented.
     *
     * @param dpopProof             whether a {@code DPoP} header was presented (not yet validated)
     * @param certificateThumbprint the {@code x5t#S256} of a believed client certificate, or
     *                              {@code null}; a blank value is none
     */
    public record Presented(boolean dpopProof, String certificateThumbprint) {

        public Presented {
            if (certificateThumbprint != null && certificateThumbprint.isBlank()) {
                certificateThumbprint = null;
            }
        }
    }

    /** The decision for one token request. */
    public sealed interface Decision
            permits Decision.ProveDpop, Decision.BindCertificate, Decision.Unbound, Decision.Refused {

        /** Validate the presented proof; a valid one binds {@code cnf.jkt}, {@code token_type} {@code DPoP}. */
        record ProveDpop() implements Decision {
        }

        /** @param thumbprint the certificate's {@code x5t#S256}, bound as {@code cnf["x5t#S256"]}, {@code Bearer} */
        record BindCertificate(String thumbprint) implements Decision {

            public BindCertificate {
                if (thumbprint == null || thumbprint.isBlank()) {
                    throw new IllegalArgumentException("thumbprint must not be blank");
                }
            }
        }

        /** An unbound {@code Bearer} token, which the caller counts. */
        record Unbound() implements Decision {
        }

        /** @param refusal why no token is minted */
        record Refused(Refusal refusal) implements Decision {

            public Refused {
                if (refusal == null) {
                    throw new IllegalArgumentException("refusal must not be null");
                }
            }
        }
    }

    /** Why a token request is refused, with the error it answers (ADR-IAM-009, the failures under its table). */
    public enum Refusal {

        /** A {@code dpop} client sent no proof. */
        MISSING_DPOP_PROOF(AuthorizationError.INVALID_DPOP_PROOF, "a DPoP proof is required for this client"),

        /** A {@code dpop} client's proof failed validation; decided by the caller after {@link Decision.ProveDpop}. */
        INVALID_DPOP_PROOF(AuthorizationError.INVALID_DPOP_PROOF, "the DPoP proof is invalid"),

        /** An {@code mtls} client presented no certificate. */
        MISSING_CERTIFICATE(AuthorizationError.INVALID_REQUEST, "a client certificate is required for this client"),

        /** An {@code mtls} client where the certificate is not believed. */
        CERTIFICATE_NOT_BELIEVED(AuthorizationError.INVALID_CLIENT, "client authentication failed"),

        /** A {@code none} client that may not have an unbound token here. */
        UNBOUND_NOT_ALLOWED(AuthorizationError.INVALID_CLIENT, "client authentication failed");

        private final AuthorizationError error;
        private final String description;

        Refusal(AuthorizationError error, String description) {
            this.error = error;
            this.description = description;
        }

        /** The OAuth error the token endpoint answers. */
        public AuthorizationError error() {
            return error;
        }

        /** The {@code error_description}; it never says more than the error does about the client. */
        public String description() {
            return description;
        }
    }

    private static final Decision PROVE_DPOP = new Decision.ProveDpop();
    private static final Decision UNBOUND = new Decision.Unbound();

    /**
     * Decides how the token is bound.
     *
     * @param profile    the tenant's profile (never {@code null})
     * @param client     the authenticated client (never {@code null})
     * @param deployment what the deployment believes and allows (never {@code null})
     * @param presented  what the request presented (never {@code null})
     * @return the decision
     */
    public static Decision decide(
            SecurityProfile profile, Client client, Deployment deployment, Presented presented) {
        if (profile == null || client == null || deployment == null || presented == null) {
            throw new IllegalArgumentException("profile, client, deployment and presented must not be null");
        }
        return switch (client.senderConstraint()) {
            case DPOP -> presented.dpopProof() ? PROVE_DPOP : refused(Refusal.MISSING_DPOP_PROOF);
            case MTLS -> {
                if (!deployment.certificatesBelieved()) {
                    yield refused(Refusal.CERTIFICATE_NOT_BELIEVED);
                }
                yield presented.certificateThumbprint() == null
                        ? refused(Refusal.MISSING_CERTIFICATE)
                        : new Decision.BindCertificate(presented.certificateThumbprint());
            }
            case NONE -> mayBeUnbound(profile, client, deployment) ? UNBOUND : refused(Refusal.UNBOUND_NOT_ALLOWED);
        };
    }

    /**
     * {@code none} is refused for a public client on any profile, for every client under
     * {@code fapi2}, for a client whose authentication method may not hold it, and wherever the
     * deployment does not allow unbound clients. A stored row is checked here at use, because the
     * write-time refusals can be bypassed by raw SQL and the deployment's setting can change.
     */
    private static boolean mayBeUnbound(SecurityProfile profile, Client client, Deployment deployment) {
        boolean profileAllows = switch (profile) {
            case STANDARD -> true;
            case FAPI2 -> false;
        };
        return profileAllows
                && deployment.unboundClientsAllowed()
                && client instanceof ConfidentialClient confidential
                && SenderConstraint.NONE.permits(confidential.authMethod());
    }

    private static Decision refused(Refusal refusal) {
        return new Decision.Refused(refusal);
    }
}
