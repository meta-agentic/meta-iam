package dev.tessera.iam.adapter.rest;

import io.smallrye.mutiny.Uni;
import dev.tessera.iam.adapter.rest.config.ClientCredentialsConfig;
import dev.tessera.iam.adapter.rest.dto.OAuthErrorDto;
import dev.tessera.iam.adapter.rest.dto.TokenResponseDto;
import dev.tessera.iam.adapter.rest.ratelimit.RateLimited;
import dev.tessera.iam.adapter.rest.tenancy.TenantContext;
import dev.tessera.iam.adapter.rest.tenancy.TenantScoped;
import dev.tessera.iam.adapter.rest.token.ClientCertificateThumbprint;
import dev.tessera.iam.adapter.rest.token.TrustedClientCertificate;
import dev.tessera.iam.domain.client.ClientSecretPresentation;
import dev.tessera.iam.application.port.in.ClientCredentialsUseCase;
import dev.tessera.iam.application.port.in.ClientCredentialsUseCase.ClientCredentialsCommand;
import dev.tessera.iam.application.port.in.RefreshUseCase;
import dev.tessera.iam.application.port.in.RefreshUseCase.RefreshCommand;
import dev.tessera.iam.application.port.in.TokenUseCase;
import dev.tessera.iam.application.port.in.TokenUseCase.TokenRequestCommand;
import dev.tessera.iam.application.port.in.TokenUseCase.TokenResult;
import dev.tessera.iam.domain.authcode.AuthorizationError;
import dev.tessera.iam.domain.tenancy.RealmKey;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.tags.Tag;

/**
 * The token endpoint ({@code POST /token}): the Authorization Code + PKCE flow
 * ({@code grant_type=authorization_code}, RFC 6749 §4.1.3), the refresh grant, and, when
 * enabled, the {@code client_credentials} grant (RFC 6749 §4.4).
 *
 * <p>A thin shell over {@link TokenUseCase}: it parses the form-encoded request, supports
 * the client presenting its secret via the body ({@code client_secret}) or HTTP Basic, or, for
 * the {@code client_credentials} grant, a JWT client assertion (RFC 7523 §2.2), and renders the
 * use case's outcome:
 * <ul>
 *   <li><strong>success</strong>: a {@code 200} {@link TokenResponseDto} with the signed
 *       RFC 9068 access token (and the ID token for an OIDC request), with the no-store
 *       cache headers RFC 6749 §5.1 requires;</li>
 *   <li><strong>failure</strong>: an RFC 6749 §5.2 error body. An {@code invalid_client}
 *       maps to {@code 401}; every other error to {@code 400}.</li>
 * </ul>
 *
 * <p>The endpoint deliberately learns nothing about <em>which</em> security check failed —
 * the use case collapses indistinguishable failures to {@code invalid_grant} (replayed or
 * unknown code, expired code, redirect-URI mismatch, PKCE mismatch) so a client cannot probe
 * the difference. The reactive fold keeps the (off-loop) Argon2id verify and JWS signing off
 * the event loop; this adapter only maps the result.
 */
@Path("/token")
@Tag(name = "token", description = "OAuth 2.0 / OIDC token endpoint.")
@TenantScoped
@RateLimited
public class TokenResource {

    private static final String GRANT_AUTHORIZATION_CODE = "authorization_code";
    private static final String GRANT_REFRESH_TOKEN = "refresh_token";
    private static final String GRANT_CLIENT_CREDENTIALS = "client_credentials";

    @Inject
    TokenUseCase token;

    @Inject
    RefreshUseCase refresh;

    @Inject
    ClientCredentialsUseCase clientCredentials;

    @Inject
    ClientCredentialsConfig clientCredentialsConfig;

    @Inject
    TenantContext tenantContext;

    @Inject
    TrustedClientCertificate clientCertificates;

    @POST
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(
            operationId = "token",
            summary = "Redeem an authorization code for tokens (Authorization Code + PKCE)")
    public Uni<Response> token(
            @HeaderParam("Authorization") String authorization,
            @HeaderParam("DPoP") String dpopProof,
            @HeaderParam(ClientCertificateThumbprint.HEADER) String clientCertificate,
            @FormParam("grant_type") String grantType,
            @FormParam("code") String code,
            @FormParam("redirect_uri") String redirectUri,
            @FormParam("client_id") String clientId,
            @FormParam("client_secret") String clientSecret,
            @FormParam("client_assertion_type") String clientAssertionType,
            @FormParam("client_assertion") String clientAssertion,
            @FormParam("code_verifier") String codeVerifier,
            @FormParam("refresh_token") String refreshToken,
            @FormParam("scope") String scope,
            @FormParam("resource") List<String> resources) {

        RealmKey realm = tenantContext.realm();

        // HTTP Basic client authentication takes precedence over body params (RFC 6749
        // §2.3.1 recommends Basic). Which way a confidential client may present its credential
        // is decided by its registration; a public client presents neither and relies on PKCE
        // (or refresh possession).
        BasicCredentials basic = BasicCredentials.parse(authorization);
        String resolvedClientId = basic != null ? basic.clientId() : clientId;
        String resolvedSecret = basic != null ? basic.clientSecret() : clientSecret;
        ClientSecretPresentation presentation =
                basic != null ? ClientSecretPresentation.BASIC : ClientSecretPresentation.POST;
        String challenge = basic != null ? PresentedClientCredentials.BASIC_CHALLENGE : null;
        boolean assertionPresented =
                PresentedClientCredentials.assertionPresented(clientAssertionType, clientAssertion);
        if (assertionPresented && !GRANT_CLIENT_CREDENTIALS.equals(grantType)) {
            return error(Response.Status.UNAUTHORIZED, AuthorizationError.INVALID_CLIENT,
                    "a client assertion is accepted only for the client_credentials grant");
        }

        if (GRANT_AUTHORIZATION_CODE.equals(grantType)) {
            if (isBlank(resolvedClientId) || isBlank(code) || isBlank(redirectUri)
                    || isBlank(codeVerifier)) {
                return error(Response.Status.BAD_REQUEST, AuthorizationError.INVALID_REQUEST,
                        "code, redirect_uri, client_id and code_verifier are required");
            }
            // Sender-constraining material, both passed on: which one binds is decided by the
            // client's registered mode, never by the request (ADR-IAM-009 D1). The DPoP proof is
            // opaque to this adapter; the certificate thumbprint is computed here from the
            // edge-asserted certificate, and only where that header is believed.
            String certThumbprint = clientCertificates.thumbprint(clientCertificate);
            TokenRequestCommand command = new TokenRequestCommand(
                    realm, code, redirectUri, resolvedClientId, resolvedSecret, codeVerifier,
                    dpopProof, certThumbprint, presentation, nonBlank(resources));
            return token.redeemAuthorizationCode(command).map(result -> render(result, challenge));
        }

        if (GRANT_REFRESH_TOKEN.equals(grantType)) {
            if (isBlank(resolvedClientId) || isBlank(refreshToken)) {
                return error(Response.Status.BAD_REQUEST, AuthorizationError.INVALID_REQUEST,
                        "refresh_token and client_id are required");
            }
            RefreshCommand command = new RefreshCommand(
                    realm, refreshToken, resolvedClientId, resolvedSecret, presentation, scope, nonBlank(resources));
            return refresh.redeem(command).map(result -> render(result, challenge));
        }

        if (GRANT_CLIENT_CREDENTIALS.equals(grantType) && clientCredentialsConfig.enabled()) {
            PresentedClientCredentials presented = PresentedClientCredentials.read(
                    authorization, clientId, clientSecret, clientAssertionType, clientAssertion);
            if (presented instanceof PresentedClientCredentials.Refused refused) {
                return error(refused.status(), refused.error(), refused.description());
            }
            PresentedClientCredentials.Presented credential = (PresentedClientCredentials.Presented) presented;
            if (isBlank(credential.clientId())) {
                return Uni.createFrom().item(errorBody(Response.Status.UNAUTHORIZED, AuthorizationError.INVALID_CLIENT,
                        "client authentication is required", credential.challenge()));
            }
            ClientCredentialsCommand command = new ClientCredentialsCommand(
                    realm, credential.clientId(), credential.clientSecret(), credential.secretPresentation(),
                    credential.clientAssertion(), scope, resources, clientCertificates.thumbprint(clientCertificate),
                    dpopProof);
            return clientCredentials.issue(command).map(result -> render(result, credential.challenge()));
        }

        return error(Response.Status.BAD_REQUEST,
                AuthorizationError.UNSUPPORTED_GRANT_TYPE,
                "grant_type is not supported");
    }

    private static Response render(TokenResult result, String challenge) {
        return switch (result) {
            case TokenResult.Issued issued -> success(issued);
            case TokenResult.Failed failed -> {
                Response.Status status = failed.error() == AuthorizationError.INVALID_CLIENT
                        ? Response.Status.UNAUTHORIZED
                        : Response.Status.BAD_REQUEST;
                yield errorBody(status, failed.error(), failed.description(),
                        failed.error() == AuthorizationError.INVALID_CLIENT ? challenge : null);
            }
        };
    }

    private static Response success(TokenResult.Issued issued) {
        TokenResponseDto body = new TokenResponseDto(
                issued.accessToken(),
                issued.tokenType(),
                issued.expiresInSecs(),
                issued.scope(),
                issued.idToken(),
                issued.refreshToken());
        // RFC 6749 §5.1: token responses must not be cached.
        return Response.ok(body)
                .header("Cache-Control", "no-store")
                .header("Pragma", "no-cache")
                .build();
    }

    private static Uni<Response> error(
            Response.Status status, AuthorizationError error, String description) {
        return Uni.createFrom().item(errorBody(status, error, description, null));
    }

    /** @param challenge the {@code WWW-Authenticate} value after HTTP Basic (RFC 6749 §5.2), or {@code null} */
    private static Response errorBody(
            Response.Status status, AuthorizationError error, String description, String challenge) {
        Response.ResponseBuilder builder = Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity(new OAuthErrorDto(error.code(), description))
                .header("Cache-Control", "no-store")
                .header("Pragma", "no-cache")
                .header("WWW-Authenticate", challenge);
        // RFC 9449 §5: signal DPoP (and the accepted algorithms) when a dpop client's proof was
        // missing or invalid, so the client knows to retry with a proof.
        if (error == AuthorizationError.INVALID_DPOP_PROOF) {
            builder.header("WWW-Authenticate", "DPoP algs=\"ES256\"");
        }
        return builder.build();
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** RFC 8707 {@code resource} values with empty ones dropped (RFC 6749 §3.1: treated as omitted). */
    private static List<String> nonBlank(List<String> values) {
        return values == null ? List.of() : values.stream().filter(v -> !isBlank(v)).toList();
    }
}
