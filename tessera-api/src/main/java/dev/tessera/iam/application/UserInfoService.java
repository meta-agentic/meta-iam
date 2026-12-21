package dev.tessera.iam.application;

import dev.tessera.iam.application.port.in.UserInfoUseCase;
import dev.tessera.iam.application.port.out.AccessTokenIntrospectorPort;
import dev.tessera.iam.application.port.out.AccessTokenIntrospectorPort.VerifiedAccessToken;
import dev.tessera.iam.application.port.out.ClientRepositoryPort;
import dev.tessera.iam.application.port.out.DpopProofValidatorPort;
import dev.tessera.iam.application.port.out.UserProfilePort;
import dev.tessera.iam.domain.client.Client;
import io.smallrye.mutiny.Uni;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Application service for the UserInfo endpoint (OpenID Connect Core 1.0 §5.3).
 *
 * <p>The endpoint is a protected resource with its own audience, {@code <issuer>/userinfo}
 * (ADR-IAM-009 D3 consequence 5): a client that calls it registers that value among its
 * {@code user_audiences} and obtains a token naming it, as for any other resource. A presented
 * access token is accepted only when, in this order:
 * <ol>
 *   <li>it verifies against a key published for the request's realm, names that realm in its realm
 *       claims, carries this realm's issuer and has not expired, exactly as introspection decides
 *       ({@link IntrospectService});</li>
 *   <li>its {@code aud} names this endpoint;</li>
 *   <li>it is presented with the proof its binding requires: a DPoP-bound token ({@code cnf.jkt})
 *       with {@code Authorization: DPoP} and a proof for this method and URL, carrying the token's
 *       hash in {@code ath}, signed by the bound key (RFC 9449 §7.1); a certificate-bound token
 *       ({@code cnf["x5t#S256"]}) as a bearer token over a connection whose certificate the edge
 *       asserts and that matches (RFC 8705 §3); an unbound token as a bearer token;</li>
 *   <li>its tenant is registered and active, and its client still exists and has not had its grants
 *       revoked since the token was issued ({@code grants_valid_after}, ADR-IAM-009 D5).</li>
 * </ol>
 * Every failure above is {@code invalid_token}, apart from a bad proof, which is
 * {@code invalid_dpop_proof}. A token that passes them but was not issued for a person with
 * {@code openid} is {@code insufficient_scope}: a {@code client_credentials} token, whose
 * {@code sub} is its client, has no user to describe.
 *
 * <p>The claims released are those of the granted scopes that are, at the time of the call,
 * registered for the client and offered in the realm (installation ∩ realm), through the filter the
 * ID token uses ({@link ProfileClaims#released}): a scope narrowed away after the token was issued
 * releases nothing.
 *
 * <p>An access token is self-contained: {@code /revoke} does nothing to it (see
 * {@link RevokeService}), so a token is refused here before it expires only by the operator's
 * revocation of its client's grants, the client's removal or the tenant's suspension.
 */
public final class UserInfoService implements UserInfoUseCase {

    static final String OPENID = "openid";
    private static final String BEARER = "Bearer";
    private static final String DPOP = "DPoP";
    private static final String JKT = "jkt";
    private static final String X5T_S256 = "x5t#S256";

    private final AccessTokenIntrospectorPort accessTokens;
    private final DpopProofValidatorPort dpop;
    private final ClientRepositoryPort clients;
    private final UserProfilePort profiles;
    private final ClientProfileCheck tenants;
    private final Clock clock;
    private final String issuer;
    private final String endpoint;

    /**
     * @param issuer the configured issuer; the endpoint, and so its audience, is
     *               {@code <issuer>/userinfo} (never blank)
     */
    public UserInfoService(
            AccessTokenIntrospectorPort accessTokens,
            DpopProofValidatorPort dpop,
            ClientRepositoryPort clients,
            UserProfilePort profiles,
            ClientProfileCheck tenants,
            Clock clock,
            String issuer) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("issuer must not be blank");
        }
        this.accessTokens = requireNonNull(accessTokens, "accessTokens");
        this.dpop = requireNonNull(dpop, "dpop");
        this.clients = requireNonNull(clients, "clients");
        this.profiles = requireNonNull(profiles, "profiles");
        this.tenants = requireNonNull(tenants, "tenants");
        this.clock = requireNonNull(clock, "clock");
        this.issuer = issuer;
        this.endpoint = endpoint(issuer);
    }

    /**
     * @param issuer the configured issuer
     * @return the UserInfo endpoint's URL, which is also its audience
     */
    public static String endpoint(String issuer) {
        String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        return base + "/userinfo";
    }

    @Override
    public Uni<UserInfoResult> userInfo(UserInfoCommand command) {
        requireNonNull(command, "command");
        Instant now = clock.instant();
        return accessTokens.verify(command.realm(), command.accessToken())
                .flatMap(verified -> accepted(command, verified, now));
    }

    private Uni<UserInfoResult> accepted(UserInfoCommand command, Optional<VerifiedAccessToken> verified,
            Instant now) {
        String presentedScheme = command.scheme() == Scheme.DPOP ? DPOP : BEARER;
        if (verified.isEmpty()) {
            return invalid(presentedScheme, "the access token is not valid");
        }
        VerifiedAccessToken token = verified.get();
        String challenge = DPOP.equals(token.tokenType()) ? DPOP : presentedScheme;
        // ADR-IAM-003 D4b: the realm claims, iss and exp decide, as at introspection.
        if (!token.mintedIn(command.realm()) || !sameText(issuer, token.issuer())
                || token.expiresAt() == null || now.getEpochSecond() >= token.expiresAt()) {
            return invalid(challenge, "the access token is not valid");
        }
        // ADR-IAM-009 D3: a token for another resource is not accepted here.
        if (token.audience().stream().noneMatch(aud -> sameText(endpoint, aud))) {
            return invalid(challenge, "the access token is not for this resource");
        }
        return bound(command, token, challenge, now)
                .flatMap(refusal -> refusal != null ? Uni.createFrom().item(refusal) : current(command, token, challenge));
    }

    /** The binding check of RFC 9449 §7.1 and RFC 8705 §3: {@code null} when it holds. */
    private Uni<UserInfoResult> bound(UserInfoCommand command, VerifiedAccessToken token, String challenge,
            Instant now) {
        Map<String, Object> cnf = token.confirmation();
        if (cnf == null || cnf.isEmpty()) {
            // An unbound token is a bearer token; one sent under the DPoP scheme is refused rather
            // than read as if it were bound (RFC 9449 §7.1).
            return command.scheme() == Scheme.BEARER
                    ? Uni.createFrom().nullItem()
                    : invalid(challenge, "the access token is not DPoP-bound");
        }
        if (cnf.size() != 1) {
            return invalid(challenge, "the access token's binding is not understood");
        }
        if (cnf.get(JKT) instanceof String jkt) {
            if (command.scheme() != Scheme.DPOP) {
                return invalid(DPOP, "a DPoP-bound access token must be presented with the DPoP scheme");
            }
            if (command.dpopProof() == null || command.dpopProof().isBlank()) {
                return proofRefused("a DPoP proof is required");
            }
            return dpop.validate(new DpopProofValidatorPort.Request(
                            command.dpopProof(), command.method(), endpoint, now, command.accessToken()))
                    .map(result -> switch (result) {
                        case DpopProofValidatorPort.Result.Invalid invalid ->
                                new UserInfoResult.InvalidDpopProof("the DPoP proof is not valid");
                        case DpopProofValidatorPort.Result.Valid valid -> sameText(jkt, valid.jkt())
                                ? null
                                : new UserInfoResult.InvalidToken(DPOP,
                                        "the DPoP proof is not signed by the key the token is bound to");
                    });
        }
        if (cnf.get(X5T_S256) instanceof String thumbprint) {
            if (command.scheme() != Scheme.BEARER) {
                return invalid(challenge, "a certificate-bound access token is presented as a bearer token");
            }
            return sameText(thumbprint, command.certThumbprint())
                    ? Uni.createFrom().nullItem()
                    : invalid(BEARER, "the access token is bound to another client certificate");
        }
        return invalid(challenge, "the access token's binding is not understood");
    }

    /** What is decided at the time of the call: the tenant, the client, the scopes. */
    private Uni<UserInfoResult> current(UserInfoCommand command, VerifiedAccessToken token, String challenge) {
        return tenants.isServed(command.realm()).flatMap(served -> {
            if (!served) {
                return invalid(challenge, "the access token is not valid");
            }
            return clients.findByClientId(command.realm(), token.clientId())
                    .flatMap(client -> released(command, token, client, challenge));
        });
    }

    private Uni<UserInfoResult> released(UserInfoCommand command, VerifiedAccessToken token, Client client,
            String challenge) {
        if (client == null || revoked(client, token)) {
            return invalid(challenge, "the access token is not valid");
        }
        Set<String> granted = scopes(token.scope());
        // A token for a person carries openid and a subject that is not its client; a
        // client_credentials token's sub is its client_id (RFC 9068 §2.2).
        if (!granted.contains(OPENID) || token.subject() == null || sameText(token.clientId(), token.subject())) {
            return Uni.createFrom().item(new UserInfoResult.InsufficientScope(challenge));
        }
        // The client level of installation ∩ realm ∩ client: what its registration allows now.
        Set<String> registered = new LinkedHashSet<>();
        for (String scope : granted) {
            if (OPENID.equals(scope) || client.userScopes().contains(scope)) {
                registered.add(scope);
            }
        }
        return tenants.scopes().of(command.realm())
                .flatMap(offered -> ProfileClaims.userInfo(profiles, command.realm(), token.subject(), registered,
                        offered))
                .map(claims -> new UserInfoResult.Claims(claims.claims()));
    }

    /** A token issued before the client's {@code grants_valid_after} is revoked (ADR-IAM-009 D5). */
    private static boolean revoked(Client client, VerifiedAccessToken token) {
        Instant validAfter = client.grantsValidAfter();
        return validAfter != null && (token.issuedAt() == null || token.issuedAt() < validAfter.getEpochSecond());
    }

    private static Set<String> scopes(String scope) {
        if (scope == null || scope.isBlank()) {
            return Set.of();
        }
        return new LinkedHashSet<>(Arrays.asList(scope.trim().split(" +")));
    }

    private static Uni<UserInfoResult> invalid(String scheme, String description) {
        return Uni.createFrom().item(new UserInfoResult.InvalidToken(scheme, description));
    }

    private static Uni<UserInfoResult> proofRefused(String description) {
        return Uni.createFrom().item(new UserInfoResult.InvalidDpopProof(description));
    }

    /** Exact string equality without an early exit; {@code null} never matches. */
    private static boolean sameText(String expected, String presented) {
        return expected != null && presented != null
                && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                        presented.getBytes(StandardCharsets.UTF_8));
    }

    private static <T> T requireNonNull(T value, String name) {
        if (value == null) {
            throw new IllegalArgumentException(name + " must not be null");
        }
        return value;
    }
}
