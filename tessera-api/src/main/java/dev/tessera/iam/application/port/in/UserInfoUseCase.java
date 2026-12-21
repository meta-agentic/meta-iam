package dev.tessera.iam.application.port.in;

import dev.tessera.iam.domain.tenancy.RealmKey;
import io.smallrye.mutiny.Uni;
import java.util.Map;

/**
 * Inbound port for the UserInfo endpoint ({@code GET} and {@code POST /userinfo}, OpenID Connect
 * Core 1.0 §5.3).
 *
 * <p>The endpoint is a protected resource with its own audience (ADR-IAM-009 D3 consequence 5): it
 * answers an access token issued for a person with {@code openid}, for this realm, naming the
 * endpoint in its {@code aud}, presented with the proof its binding requires. It releases
 * {@code sub} and the claims of the granted scopes that are still offered at the time of the call
 * (ADR-IAM-010, "A realm's scope catalogue").
 */
public interface UserInfoUseCase {

    /**
     * Answers a UserInfo request.
     *
     * @param command the request (never {@code null})
     * @return a {@link Uni} emitting the claims, or why the token is refused
     */
    Uni<UserInfoResult> userInfo(UserInfoCommand command);

    /** How the access token was presented. */
    enum Scheme {
        /** {@code Authorization: Bearer}, or the form body of a {@code POST} (RFC 6750 §2.1, §2.2). */
        BEARER,
        /** {@code Authorization: DPoP} with a {@code DPoP} proof header (RFC 9449 §7.1). */
        DPOP
    }

    /**
     * A parsed UserInfo request.
     *
     * @param realm          the request's realm (never {@code null})
     * @param accessToken    the presented access token (never blank)
     * @param scheme         how it was presented (never {@code null})
     * @param dpopProof      the {@code DPoP} header, or {@code null}
     * @param method         the request's HTTP method, which a DPoP proof's {@code htm} must name
     * @param certThumbprint the thumbprint of the client certificate the edge asserted, where that
     *                       header is believed, else {@code null}
     */
    record UserInfoCommand(
            RealmKey realm, String accessToken, Scheme scheme, String dpopProof, String method,
            String certThumbprint) {

        public UserInfoCommand {
            if (realm == null || scheme == null) {
                throw new IllegalArgumentException("realm and scheme must not be null");
            }
            if (accessToken == null || accessToken.isBlank()) {
                throw new IllegalArgumentException("accessToken must not be blank");
            }
            if (method == null || method.isBlank()) {
                throw new IllegalArgumentException("method must not be blank");
            }
        }
    }

    /** The outcome of a UserInfo request. */
    sealed interface UserInfoResult {

        /**
         * The claims to return.
         *
         * @param claims {@code sub} and the released profile claims
         */
        record Claims(Map<String, Object> claims) implements UserInfoResult {
            public Claims {
                claims = Map.copyOf(claims);
            }
        }

        /**
         * The token is not one this endpoint accepts: malformed, not signed by this realm, of
         * another realm, expired, for another audience, of a tenant not served, of a client that is
         * gone or whose grants were revoked, or presented without the binding it requires
         * (RFC 6750 §3.1 {@code invalid_token}).
         *
         * @param challengeScheme the scheme to challenge with: {@code DPoP} for a DPoP-bound token or
         *                        a DPoP presentation, otherwise {@code Bearer}
         * @param description     a short {@code error_description}
         */
        record InvalidToken(String challengeScheme, String description) implements UserInfoResult {
        }

        /** The DPoP proof is missing or fails a check (RFC 9449 §7.1 {@code invalid_dpop_proof}). */
        record InvalidDpopProof(String description) implements UserInfoResult {
        }

        /**
         * The token is valid but was not issued for a person with {@code openid} (RFC 6750 §3.1
         * {@code insufficient_scope}), such as a {@code client_credentials} token.
         *
         * @param challengeScheme as for {@link InvalidToken}
         */
        record InsufficientScope(String challengeScheme) implements UserInfoResult {
        }
    }
}
