package dev.tessera.iam.adapter.rest;

import dev.tessera.iam.adapter.rest.ratelimit.RateLimited;
import dev.tessera.iam.adapter.rest.tenancy.TenantContext;
import dev.tessera.iam.adapter.rest.tenancy.TenantScoped;
import dev.tessera.iam.adapter.rest.token.ClientCertificateThumbprint;
import dev.tessera.iam.adapter.rest.token.TrustedClientCertificate;
import dev.tessera.iam.application.port.in.UserInfoUseCase;
import dev.tessera.iam.application.port.in.UserInfoUseCase.Scheme;
import dev.tessera.iam.application.port.in.UserInfoUseCase.UserInfoCommand;
import dev.tessera.iam.application.port.in.UserInfoUseCase.UserInfoResult;
import io.smallrye.mutiny.Uni;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.regex.Pattern;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.tags.Tag;

/**
 * The UserInfo endpoint (OpenID Connect Core 1.0 §5.3), {@code GET} and {@code POST}.
 *
 * <p><strong>Where the token is read.</strong> From the {@code Authorization} header, as
 * {@code Bearer} (RFC 6750 §2.1) or as {@code DPoP} with a {@code DPoP} proof header
 * (RFC 9449 §7.1), or, on a form-encoded {@code POST}, from the {@code access_token} form
 * parameter (RFC 6750 §2.2), which OpenID Connect Core 1.0 §5.3.1 allows by referring to RFC 6750
 * §2 as a whole. A form-body token is a bearer token: a DPoP-bound token is refused there, as it
 * would be under the {@code Bearer} scheme. A token in the query string (RFC 6750 §2.3) is never
 * read: such a request is refused with {@code invalid_request}, as is one that presents a token in
 * more than one place (RFC 6750 §2).
 *
 * <p><strong>Answers.</strong> {@code 200} with {@code sub} and the released claims as JSON. A
 * request with no token is {@code 401} with a challenge carrying no error code (RFC 6750 §3.1); a
 * token that is not accepted is {@code 401 invalid_token}, a bad proof {@code 401 invalid_dpop_proof},
 * and a valid token not issued for a person with {@code openid} {@code 403 insufficient_scope}, each
 * in {@code WWW-Authenticate}. Every answer is {@code Cache-Control: no-store}.
 */
@Path("/userinfo")
@Tag(name = "userinfo", description = "OpenID Connect UserInfo endpoint.")
@TenantScoped
@RateLimited
public class UserInfoResource {

    /** RFC 6750 §2.1 / RFC 9449 §7.1: a scheme, one or more spaces, then a token68. */
    private static final Pattern CREDENTIALS = Pattern.compile("([A-Za-z]+) +([A-Za-z0-9\\-._~+/]+=*)");
    private static final String DPOP_ALGS = "algs=\"ES256\"";

    @Inject
    UserInfoUseCase userInfo;

    @Inject
    TenantContext tenantContext;

    @Inject
    TrustedClientCertificate clientCertificates;

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "userinfo", summary = "Claims about the signed-in user (OpenID Connect UserInfo)")
    public Uni<Response> userInfo(
            @HeaderParam("Authorization") String authorization,
            @HeaderParam("DPoP") String dpopProof,
            @HeaderParam(ClientCertificateThumbprint.HEADER) String clientCertificate,
            @QueryParam("access_token") String queryToken) {
        return answer("GET", authorization, dpopProof, clientCertificate, queryToken, null);
    }

    /** The same request as a form-encoded {@code POST}, which may carry the token in the body. */
    @POST
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "userinfoByForm", summary = "Claims about the signed-in user, by a form POST")
    public Uni<Response> userInfoByForm(
            @HeaderParam("Authorization") String authorization,
            @HeaderParam("DPoP") String dpopProof,
            @HeaderParam(ClientCertificateThumbprint.HEADER) String clientCertificate,
            @QueryParam("access_token") String queryToken,
            @FormParam("access_token") String formToken) {
        return answer("POST", authorization, dpopProof, clientCertificate, queryToken, formToken);
    }

    /** A {@code POST} with no form body: the token is in the {@code Authorization} header only. */
    @POST
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "userinfoByPost", summary = "Claims about the signed-in user, by a POST")
    public Uni<Response> userInfoByPost(
            @HeaderParam("Authorization") String authorization,
            @HeaderParam("DPoP") String dpopProof,
            @HeaderParam(ClientCertificateThumbprint.HEADER) String clientCertificate,
            @QueryParam("access_token") String queryToken) {
        return answer("POST", authorization, dpopProof, clientCertificate, queryToken, null);
    }

    private Uni<Response> answer(String method, String authorization, String dpopProof, String clientCertificate,
            String queryToken, String formToken) {
        if (queryToken != null) {
            return Uni.createFrom().item(invalidRequest("an access token is never accepted in the query string"));
        }
        boolean inHeader = authorization != null && !authorization.isBlank();
        boolean inBody = formToken != null && !formToken.isBlank();
        if (inHeader && inBody) {
            return Uni.createFrom().item(invalidRequest("the access token is presented in more than one place"));
        }
        if (!inHeader && !inBody) {
            return Uni.createFrom().item(missingToken());
        }
        Scheme scheme;
        String token;
        if (inBody) {
            scheme = Scheme.BEARER;
            token = formToken.trim();
        } else {
            var credentials = CREDENTIALS.matcher(authorization.trim());
            if (!credentials.matches()) {
                return Uni.createFrom().item(invalidRequest("the Authorization header is malformed"));
            }
            String name = credentials.group(1);
            if ("Bearer".equalsIgnoreCase(name)) {
                scheme = Scheme.BEARER;
            } else if ("DPoP".equalsIgnoreCase(name)) {
                scheme = Scheme.DPOP;
            } else {
                // Another scheme carries no access token this endpoint reads.
                return Uni.createFrom().item(missingToken());
            }
            token = credentials.group(2);
        }
        UserInfoCommand command = new UserInfoCommand(tenantContext.realm(), token, scheme, dpopProof, method,
                clientCertificates.thumbprint(clientCertificate));
        return userInfo.userInfo(command).map(UserInfoResource::render);
    }

    private static Response render(UserInfoResult result) {
        return switch (result) {
            case UserInfoResult.Claims claims -> noStore(Response.ok(claims.claims(), MediaType.APPLICATION_JSON_TYPE))
                    .build();
            case UserInfoResult.InvalidToken invalid -> challenge(Response.Status.UNAUTHORIZED,
                    challenge(invalid.challengeScheme(), "invalid_token", invalid.description(), null));
            case UserInfoResult.InvalidDpopProof proof -> challenge(Response.Status.UNAUTHORIZED,
                    challenge("DPoP", "invalid_dpop_proof", proof.description(), null));
            case UserInfoResult.InsufficientScope insufficient -> challenge(Response.Status.FORBIDDEN,
                    challenge(insufficient.challengeScheme(), "insufficient_scope",
                            "the access token was not issued for a person with openid", "openid"));
        };
    }

    /** RFC 6750 §3.1: no token, so a challenge with no error code; DPoP is offered beside Bearer. */
    private static Response missingToken() {
        return noStore(Response.status(Response.Status.UNAUTHORIZED))
                .header("WWW-Authenticate", "Bearer")
                .header("WWW-Authenticate", "DPoP " + DPOP_ALGS)
                .build();
    }

    private static Response invalidRequest(String description) {
        return challenge(Response.Status.BAD_REQUEST, challenge("Bearer", "invalid_request", description, null));
    }

    private static Response challenge(Response.Status status, String challenge) {
        return noStore(Response.status(status)).header("WWW-Authenticate", challenge).build();
    }

    /** {@code <scheme> error="…", error_description="…"[, scope="…"][, algs="…"]}. */
    private static String challenge(String scheme, String error, String description, String scope) {
        StringBuilder value = new StringBuilder(scheme)
                .append(" error=\"").append(error).append('"')
                .append(", error_description=\"").append(description).append('"');
        if (scope != null) {
            value.append(", scope=\"").append(scope).append('"');
        }
        if ("DPoP".equals(scheme)) {
            value.append(", ").append(DPOP_ALGS);
        }
        return value.toString();
    }

    private static Response.ResponseBuilder noStore(Response.ResponseBuilder builder) {
        return builder.header("Cache-Control", "no-store").header("Pragma", "no-cache");
    }
}
