package dev.tessera.iam.launcher.edge;

import io.quarkus.vertx.http.runtime.filters.Filters;
import io.vertx.core.MultiMap;
import io.vertx.core.http.HttpHeaders;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.jboss.resteasy.reactive.common.util.Encode;
import org.jboss.resteasy.reactive.common.util.PathSegmentImpl;

/**
 * Keeps the authorization endpoint outside the CORS policy (RFC 9700 §2.6), and the end-session
 * endpoint with it.
 *
 * <p>The Quarkus CORS policy ({@code quarkus.http.cors.*}) is global: once an operator lists an
 * origin in {@code TESSERA_CORS_ORIGINS} so a relying party's page can call {@code /login} or
 * the token endpoints, the same origin would also be allowed to read {@code /authorize}. That
 * endpoint is reached only by top-level browser navigation, so it never needs CORS, and RFC 9700
 * says it must not answer cross-origin requests. Here, every {@code Access-Control-*} header is
 * stripped from a response to {@code /authorize} just before it is written, so neither a
 * preflight nor an actual request from a listed origin is ever allowed. Everything else about
 * the CORS policy is unchanged, but for the one request below: an unlisted origin is still refused
 * by the CORS filter, and the other endpoints keep the configured allow-list.
 *
 * <p>One request is taken out of the origin check altogether: a form-encoded {@code POST} to the
 * authorization endpoint. OpenID Connect Core 1.0 §3.1.2.1 lets a relying party send the
 * authorization request as a form, from a page on its own origin, which the browser submits as a
 * top-level navigation carrying that page's {@code Origin}. It is not a CORS request, and the
 * deny-by-default policy would answer it {@code 403} for every relying party not listed in
 * {@code TESSERA_CORS_ORIGINS}. So for exactly that request (method {@code POST}, media type
 * {@code application/x-www-form-urlencoded}, a path that routes to {@code /authorize}) the
 * {@code Origin} header is removed before the CORS filter reads it. Nothing else changes: the
 * response still carries no {@code Access-Control-*} header, so script on another origin can never
 * read it; a preflight ({@code OPTIONS}) is still refused; a {@code GET}, or a {@code POST} of any
 * other media type, is checked as before; {@code /end_session} and every other endpoint keep their
 * origin policy. The request itself is protected the way a {@code GET} is: the response goes only to
 * a redirect URI registered for the client and matched exactly, it carries the client's
 * {@code state}, and the code it may carry is bound to the PKCE challenge and that redirect URI, so
 * a page that submits it on a user's behalf gains nothing it could not get with a link. The
 * session cookie is {@code SameSite=Strict} and is not sent with a cross-site post, and the
 * sign-in and consent steps keep their own token and fetch-site checks.
 *
 * <p>The end-session endpoint ({@code /end_session}, OpenID Connect RP-Initiated Logout 1.0) is
 * reached the same way, by top-level navigation that carries the session cookie, and is excluded
 * on the same terms: a listed origin may not end a user's session, or read the answer, from
 * script.
 *
 * <p>Registered ahead of the CORS filter (priority 300), which answers a preflight and ends the
 * response itself, so the strip is in place before any CORS header can be written.
 *
 * <p>The match is computed in two steps so it cannot be narrower than the routing:
 *
 * <ol>
 *   <li>The path the router actually matches is rebuilt with Quarkus REST's own code, the way
 *       {@code ResteasyReactiveRequestContext.initPathSegments} does it: the router's normalized
 *       path is split on {@code /}, each segment is parsed by {@link PathSegmentImpl} (matrix
 *       parameters cut, the name decoded by {@link Encode#decodePath}), and when any segment
 *       carried matrix parameters the path is rebuilt from the decoded names. So
 *       {@code /authorize;x=1} and {@code /authorize%2F;x=1} both become routable paths here
 *       exactly as they do for the router.</li>
 *   <li>That path is then matched widely: each segment is cut at {@code ;}, decoded, split on
 *       {@code /} again and cut at {@code ;} again, empty names are dropped, and the path matches
 *       when the last name is {@code authorize} or {@code end_session}. This also covers a
 *       trailing slash, a doubled slash and any realm-scoped {@code …/authorize} route.</li>
 * </ol>
 *
 * <p>Erring toward a match only removes CORS headers a path never needed; missing one would open
 * the endpoint.
 */
@ApplicationScoped
public class AuthorizeCorsExclusion {

    /** Above the Quarkus CORS filter's priority (300): a higher priority runs first. */
    static final int PRIORITY = 310;

    /** The endpoints reached only by top-level navigation: never a CORS resource. */
    private static final Set<String> NAVIGATION_SEGMENTS = Set.of("authorize", "end_session");

    private static final List<String> CORS_RESPONSE_HEADERS = List.of(
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Credentials",
            "Access-Control-Allow-Methods",
            "Access-Control-Allow-Headers",
            "Access-Control-Allow-Private-Network",
            "Access-Control-Expose-Headers",
            "Access-Control-Max-Age");

    void register(@Observes Filters filters) {
        filters.register(this::handle, PRIORITY);
    }

    void handle(RoutingContext ctx) {
        if (isFormPostToAuthorize(ctx.request(), ctx.normalizedPath())) {
            // A top-level form navigation, not a CORS request: see the class comment.
            ctx.request().headers().remove(HttpHeaders.ORIGIN);
        }
        if (isAuthorizeEndpoint(ctx.normalizedPath())) {
            ctx.addHeadersEndHandler(v -> {
                MultiMap headers = ctx.response().headers();
                CORS_RESPONSE_HEADERS.forEach(headers::remove);
            });
        }
        ctx.next();
    }

    /**
     * @param request        the request
     * @param normalizedPath the router's normalized request path
     * @return whether it is a form-encoded {@code POST} that can route to the authorization endpoint
     *         (never the end-session endpoint)
     */
    static boolean isFormPostToAuthorize(HttpServerRequest request, String normalizedPath) {
        return HttpMethod.POST.equals(request.method())
                && isFormEncoded(request.getHeader(HttpHeaders.CONTENT_TYPE))
                && routesToAuthorizationEndpoint(normalizedPath);
    }

    /**
     * @param normalizedPath the router's normalized request path
     * @return whether the path can route to the authorization endpoint, not the end-session one
     */
    static boolean routesToAuthorizationEndpoint(String normalizedPath) {
        return "authorize".equals(lastName(normalizedPath));
    }

    /**
     * @param contentType the request's {@code Content-Type}, or {@code null}
     * @return whether its media type, parameters aside, is {@code application/x-www-form-urlencoded}
     */
    static boolean isFormEncoded(String contentType) {
        if (contentType == null) {
            return false;
        }
        int parameters = contentType.indexOf(';');
        String mediaType = (parameters < 0 ? contentType : contentType.substring(0, parameters)).trim();
        return "application/x-www-form-urlencoded".equalsIgnoreCase(mediaType);
    }

    /**
     * @param normalizedPath the router's normalized request path
     * @return whether the path can route to the authorization or the end-session endpoint
     */
    static boolean isAuthorizeEndpoint(String normalizedPath) {
        String lastName = lastName(normalizedPath);
        return lastName != null && NAVIGATION_SEGMENTS.contains(lastName);
    }

    /** The last segment name the path can route by, matched widely (see the class comment), or {@code null}. */
    private static String lastName(String normalizedPath) {
        if (normalizedPath == null) {
            return null;
        }
        String lastName = null;
        for (String rawSegment : routedPath(normalizedPath).split("/")) {
            for (String piece : decode(cutMatrix(rawSegment)).split("/")) {
                String name = cutMatrix(piece);
                if (!name.isEmpty()) {
                    lastName = name;
                }
            }
        }
        return lastName;
    }

    /**
     * The path Quarkus REST routes on, rebuilt with its own segment parsing: unchanged unless a
     * segment carries matrix parameters, then {@code /}-joined decoded segment names, keeping a
     * trailing slash.
     *
     * <p>This replays Quarkus REST implementation utilities ({@link PathSegmentImpl},
     * {@link Encode}) and the steps of its {@code initPathSegments}, not a public SPI: on a Quarkus
     * upgrade, {@code CorsAllowedOriginTest.routedEncodingsNeverOpenAuthorize} is the guard to
     * re-check.
     */
    static String routedPath(String normalizedPath) {
        List<PathSegmentImpl> segments = new ArrayList<>();
        boolean matrix = false;
        try {
            for (String segment : normalizedPath.split("/")) {
                if (segment.isEmpty()) {
                    continue;
                }
                PathSegmentImpl parsed = new PathSegmentImpl(segment, true);
                matrix |= parsed.hasMatrixParams();
                segments.add(parsed);
            }
        } catch (RuntimeException unparseable) {
            // The router cannot parse it either; the wide match below still applies.
            return normalizedPath;
        }
        if (!matrix) {
            return normalizedPath;
        }
        StringBuilder rebuilt = new StringBuilder();
        for (PathSegmentImpl segment : segments) {
            rebuilt.append('/').append(segment.getPath());
        }
        if (normalizedPath.endsWith("/")) {
            rebuilt.append('/');
        }
        return rebuilt.toString();
    }

    private static String cutMatrix(String segment) {
        int matrix = segment.indexOf(';');
        return matrix < 0 ? segment : segment.substring(0, matrix);
    }

    private static String decode(String segment) {
        try {
            return Encode.decodePath(segment);
        } catch (RuntimeException malformed) {
            return segment;
        }
    }
}
