package dev.tessera.iam.application;

import dev.tessera.iam.domain.client.ClientUse;
import dev.tessera.iam.application.port.in.ClientCredentialsUseCase;
import dev.tessera.iam.application.port.in.TokenUseCase.TokenResult;
import dev.tessera.iam.application.port.out.ClaimSourcePort;
import dev.tessera.iam.application.port.out.ClientAssertionVerifierPort;
import dev.tessera.iam.application.port.out.ClientAssertionVerifierPort.ReplayBudget;
import dev.tessera.iam.application.port.out.ClientKeySourcePort;
import dev.tessera.iam.application.port.out.ClientRepositoryPort;
import dev.tessera.iam.application.port.out.ClientSecretVerifierPort;
import dev.tessera.iam.application.port.out.OpaqueIdentifierPort;
import dev.tessera.iam.application.port.out.SenderConstraintEventPort;
import dev.tessera.iam.application.port.out.TokenSignerPort;
import dev.tessera.iam.domain.authcode.AuthorizationError;
import dev.tessera.iam.domain.authcode.IssuedTokenClaims;
import dev.tessera.iam.domain.authflow.ClaimContributor;
import dev.tessera.iam.domain.authflow.Subject;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.ResourceIndicators;
import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.token.ClaimSet;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.SecurityProfile;
import io.smallrye.mutiny.Uni;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Application service for the {@code client_credentials} grant (RFC 6749 §4.4): a confidential
 * client authenticates and receives an RFC 9068 access token on its own behalf.
 *
 * <p>The checks run in a fixed order, and each refusal is the RFC 6749 §5.2 error for it:
 * <ol>
 *   <li>the client exists in the request's realm, is confidential and authenticates with the
 *       method it is registered for, a secret or a JWT assertion ({@code invalid_client}
 *       otherwise: an unknown client, a public client, a wrong secret, a wrong key and a bad
 *       assertion claim look the same, in the answer and in the time it takes, and a client of
 *       another tenant is invisible under row-level security);</li>
 *   <li>the client is registered for the grant ({@code unauthorized_client});</li>
 *   <li>every requested scope is registered for it and lies within the scopes offered in its realm,
 *       the installation's set narrowed by the realm's catalogue ({@code invalid_scope}, ADR-IAM-010),
 *       so the effective set is instance ∩ tenant ∩ client: a scope not offered is refused even when
 *       the client is registered for it. With none requested it is granted all its registered
 *       scopes (RFC 6749 §3.3, the pre-defined default), which must lie within the catalogue too:
 *       a default the realm does not serve is refused, never narrowed silently;</li>
 *   <li>the token names exactly one of its registered audiences, by rule A1 of ADR-IAM-009 D3
 *       through {@link ResourceIndicators#clientAudience} ({@code invalid_target}, RFC 8707): at
 *       most one {@code resource}, which must be registered; with none, the client's only
 *       audience, and a client registered for several must name one. A client with no registered
 *       audience is issued no token ({@code unauthorized_client}), because {@code aud} is never
 *       the issuer;</li>
 *   <li>the token is bound as the client's registered mode requires, by the same
 *       {@link SenderConstraintResolver} as the authorization-code path (ADR-IAM-009 D1): a DPoP
 *       proof for {@code dpop}, a believed certificate for {@code mtls}, nothing for an allowed
 *       {@code none}.</li>
 * </ol>
 *
 * <p>The token's {@code sub} and {@code client_id} are the client. Its roles come from the
 * client's registration through {@link ClaimSourcePort} and {@link ClaimContributor}, and the
 * realm claims are stamped last, so nothing upstream can change the tenant a token names. No
 * refresh token is issued (RFC 6749 §4.4.3).
 */
public final class ClientCredentialsService implements ClientCredentialsUseCase {

    private final ClientProfileCheck profiles;
    private final ClientRepositoryPort clients;
    private final ClientSecretVerifierPort secretVerifier;
    private final ClientKeySourcePort keySource;
    private final ClientAssertionVerifierPort assertionVerifier;
    private final ClaimSourcePort claimSource;
    private final TokenSignerPort signer;
    private final OpaqueIdentifierPort identifiers;
    private final Clock clock;
    private final String issuer;
    private final Duration accessTokenTtl;
    private final SenderConstraintResolver senders;
    private final ClaimContributor contributor = new ClaimContributor();

    /**
     * @param senders binds the token as the client's mode requires; the same instance as the
     *                authorization-code path
     */
    public ClientCredentialsService(
            ClientRepositoryPort clients,
            ClientSecretVerifierPort secretVerifier,
            ClientKeySourcePort keySource,
            ClientAssertionVerifierPort assertionVerifier,
            ClaimSourcePort claimSource,
            TokenSignerPort signer,
            OpaqueIdentifierPort identifiers,
            Clock clock,
            String issuer,
            Duration accessTokenTtl,
            SenderConstraintResolver senders,
            ClientProfileCheck profiles) {
        if (profiles == null) {
            throw new IllegalArgumentException("profiles must not be null");
        }
        this.profiles = profiles;
        this.clients = requireNonNull(clients, "clients");
        this.secretVerifier = requireNonNull(secretVerifier, "secretVerifier");
        this.keySource = requireNonNull(keySource, "keySource");
        this.assertionVerifier = requireNonNull(assertionVerifier, "assertionVerifier");
        this.claimSource = requireNonNull(claimSource, "claimSource");
        this.signer = requireNonNull(signer, "signer");
        this.identifiers = requireNonNull(identifiers, "identifiers");
        this.clock = requireNonNull(clock, "clock");
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("issuer must not be blank");
        }
        this.issuer = issuer;
        requireNonNull(accessTokenTtl, "accessTokenTtl");
        if (accessTokenTtl.isZero() || accessTokenTtl.isNegative()) {
            throw new IllegalArgumentException("accessTokenTtl must be positive");
        }
        this.accessTokenTtl = accessTokenTtl;
        this.senders = requireNonNull(senders, "senders");
    }

    @Override
    public Uni<TokenResult> issue(ClientCredentialsCommand command) {
        requireNonNull(command, "command");
        return clients.findByClientId(command.realm(), command.clientId())
                .flatMap(client -> authenticate(command, client)
                        .flatMap(ok -> profiles.conformingTenant(ok, command.realm(), client, ClientUse.ACTS_FOR_ITSELF))
                        .flatMap(tenant -> tenant != null
                                ? authorize(command, (ConfidentialClient) client, tenant.profile(),
                                        profiles.scopes().effective(tenant))
                                : failed(AuthorizationError.INVALID_CLIENT, "client authentication failed")));
    }

    /** Only a confidential client with a valid credential for its method authenticates, at uniform cost. */
    private Uni<Boolean> authenticate(ClientCredentialsCommand command, Client client) {
        return ClientAuthentication.authenticate(secretVerifier, keySource, assertionVerifier, ReplayBudget.TOKEN,
                command.realm(), command.clientId(), client, command.clientSecret(), command.secretPresentation(),
                command.clientAssertion(),
                false);
    }

    private Uni<TokenResult> authorize(ClientCredentialsCommand command, ConfidentialClient client,
            SecurityProfile profile, ScopeCatalogue catalogue) {
        if (client.allowedGrants().stream().noneMatch(ClientCredentials.class::isInstance)) {
            return failed(AuthorizationError.UNAUTHORIZED_CLIENT,
                    "the client is not registered for the client_credentials grant");
        }
        Set<String> scopes = requestedScopes(command.scope());
        if (scopes.isEmpty()) {
            scopes = client.allowedScopes();
        } else if (!client.allowedScopes().containsAll(scopes)) {
            return failed(AuthorizationError.INVALID_SCOPE,
                    "a requested scope is not registered for the client");
        }
        if (!catalogue.permitsAll(scopes)) {
            return failed(AuthorizationError.INVALID_SCOPE,
                    "a requested scope is not served in this realm");
        }
        if (client.audiences().isEmpty()) {
            return failed(AuthorizationError.UNAUTHORIZED_CLIENT,
                    "the client has no registered audience");
        }
        // Rule A1 (ADR-IAM-009 D3), as on the code grant: one audience, never the issuer; a choice
        // the rule cannot make is invalid_target, and nothing is signed.
        Set<String> named;
        switch (ResourceIndicators.clientAudience(client.audiences(), command.resources(), issuer)) {
            case ResourceIndicators.Outcome.Granted chosen -> named = chosen.resources();
            case ResourceIndicators.Outcome.Refused refused -> {
                return failed(AuthorizationError.INVALID_TARGET, refused.description());
            }
        }
        Set<String> granted = scopes;
        Instant now = clock.instant();
        SenderConstraintResolver.Request binding = new SenderConstraintResolver.Request(
                command.realm(), command.clientId(), SenderConstraintEventPort.Grant.CLIENT_CREDENTIALS, profile,
                client, command.dpopProof(), command.certThumbprint(), now);
        return senders.resolve(binding).flatMap(resolution -> switch (resolution) {
            case SenderConstraintResolver.Resolution.Refused refused -> failed(refused.error(), refused.description());
            case SenderConstraintResolver.Resolution.Bound bound -> mint(command, granted, named, bound, binding, now);
        });
    }

    private Uni<TokenResult> mint(
            ClientCredentialsCommand command, Set<String> scopes, Set<String> audience,
            SenderConstraintResolver.Resolution.Bound bound, SenderConstraintResolver.Request binding, Instant now) {
        Instant expiry = now.plus(accessTokenTtl);
        String clientId = command.clientId();
        String jti = identifiers.newTokenId();
        ClaimSet base = bound.unbound()
                ? IssuedTokenClaims.accessToken(issuer, clientId, clientId, audience, scopes, jti, now, expiry)
                : IssuedTokenClaims.accessToken(issuer, clientId, clientId, audience, scopes, jti, now, expiry,
                        bound.cnf());
        return claimSource.loadClaimContext(new Subject(clientId, command.realm()), command.realm(), scopes)
                .map(context -> IssuedTokenClaims.withRealm(contributor.contribute(base, context), command.realm()))
                .flatMap(claims -> signer.sign(command.realm(), "at+jwt", claims))
                .map(token -> {
                    senders.issued(binding, bound, false);
                    return new TokenResult.Issued(
                            token, bound.tokenType(), null, accessTokenTtl.toSeconds(),
                            String.join(" ", scopes), null);
                });
    }

    private static Set<String> requestedScopes(String scope) {
        if (scope == null || scope.isBlank()) {
            return Set.of();
        }
        Set<String> scopes = new LinkedHashSet<>();
        Arrays.stream(scope.trim().split(" +")).forEach(scopes::add);
        return scopes;
    }

    private static Uni<TokenResult> failed(AuthorizationError error, String description) {
        return Uni.createFrom().item(new TokenResult.Failed(error, description));
    }

    private static <T> T requireNonNull(T value, String name) {
        if (value == null) {
            throw new IllegalArgumentException(name + " must not be null");
        }
        return value;
    }
}
