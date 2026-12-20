package dev.tessera.iam.adapter.rest.ratelimit;

import dev.tessera.iam.adapter.rest.problem.ProblemResponse;
import dev.tessera.iam.adapter.rest.ratelimit.RateLimitKey.Surface;
import dev.tessera.iam.adapter.rest.ratelimit.RateLimitStore.RateLimitDecision;
import dev.tessera.iam.adapter.rest.tenancy.TenantContext;
import jakarta.annotation.Priority;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.HttpMethod;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * Ingress rate limiter for the credential-stuffing / token-guessing surfaces. Runs as a classic
 * name-bound {@link ContainerRequestFilter} at {@link Priorities#AUTHENTICATION} {@code + 100} —
 * a higher number than {@code TenantResolutionFilter} ({@link Priorities#AUTHENTICATION}), so it
 * runs <em>after</em> tenant resolution and reads the already-bound tenant from
 * {@link TenantContext}. A request with no resolvable tenant is already {@code 400}'d upstream and
 * never reaches here.
 *
 * <p><strong>Keying.</strong> The tenant (gateway-asserted, validated upstream) is the trustworthy
 * axis and is always in the key. The {@code /token} bucket keys on the HTTP-Basic {@code client_id}
 * when present (RFC 6749 §2.3.1's preferred path) — the body {@code client_id} is deliberately not
 * read, because consuming the entity stream in a filter breaks form parsing; that case is covered
 * by the credential-lockout tier instead. {@code /authorize} keys on the query {@code client_id}
 * plus a coarse per-IP backstop. A form-encoded {@code POST /authorize} carries its {@code client_id}
 * in the body, which is not read here: this filter bounds the body before anything reads it (a
 * declared length above {@code iam.ratelimit.authorize-form-max-bytes} is {@code 413}, no declared
 * length is {@code 411}, whether or not the limiter is enabled) and spends the per-IP backstop, and
 * {@link FormClientRateLimitFilter}, which runs once the endpoint's form is read, spends the same
 * per-client bucket a {@code GET} spends. The query string of a {@code POST} is never read.
 *
 * <p><strong>Source IP is best-effort.</strong> {@code quarkus.http.proxy.trusted-proxies} is not
 * enabled, so {@code X-Forwarded-For} is spoofable by anything reaching the HTTP port. IP is
 * therefore only a secondary axis, never the sole basis of a decision; when it is absent the
 * bucket degrades to a per-tenant one rather than being skipped (fail-closed).
 *
 * <p>Every store operation is in-memory and non-blocking, so calling it on the reactive I/O
 * thread here is safe.
 */
@Provider
@RateLimited
@Priority(Priorities.AUTHENTICATION + 100)
public class RateLimitFilter implements ContainerRequestFilter {

    @Inject
    TenantContext tenantContext;

    @Inject
    RateLimitStore store;

    @Inject
    RateLimitMetrics metrics;

    // Resolved lazily (at request time): this filter is a JAX-RS interceptor that RESTEasy
    // instantiates eagerly at deployment — before the @ConfigMapping is registered with the
    // runtime config — so injecting the mapping directly would fail to resolve. By request time
    // it is available.
    @Inject
    Instance<RateLimitConfig> configInstance;

    @Override
    public void filter(ContainerRequestContext request) {
        RateLimitConfig config = configInstance.get();
        boolean authorizePost = isAuthorizePost(request);
        if (authorizePost) {
            Response refused = boundedForm(request.getHeaderString(HttpHeaders.CONTENT_LENGTH),
                    config.authorizeFormMaxBytes());
            if (refused != null) {
                request.abortWith(refused);
                return;
            }
        }
        if (!config.enabled()) {
            return;
        }

        UUID tenant = tenantContext.realmIfPresent()
                .map(realm -> realm.tenant().value())
                .orElse(null);
        String ip = sourceIp(request);

        List<Bucket> buckets = new ArrayList<>(2);
        if (isToken(request)) {
            String basicClientId = basicClientId(request.getHeaderString("Authorization"));
            String principal = basicClientId != null ? "cid:" + basicClientId : "ip:" + ip;
            buckets.add(new Bucket(
                    new RateLimitKey(Surface.TOKEN, tenant, principal), tokenPolicy(config)));
        } else if (isLogin(request)) {
            // The login form has no client_id to key on (a session, not an OAuth client, is
            // being established) — source IP is the only available principal, same
            // ingress-throttle shape as the /authorize IP backstop.
            buckets.add(new Bucket(
                    new RateLimitKey(Surface.LOGIN, tenant, "ip:" + ip), authorizePolicy(config)));
        } else {
            // A POST /authorize is keyed on its form's client_id by FormClientRateLimitFilter, once
            // the form is read; its query string is not part of the request.
            String clientId = authorizePost
                    ? null
                    : request.getUriInfo().getQueryParameters().getFirst("client_id");
            RateLimitPolicy authorizePolicy = authorizePolicy(config);
            if (clientId != null && !clientId.isBlank()) {
                buckets.add(new Bucket(
                        new RateLimitKey(Surface.AUTHORIZE, tenant, "cid:" + clientId), authorizePolicy));
            }
            buckets.add(new Bucket(
                    new RateLimitKey(Surface.AUTHORIZE_IP, tenant, "ip:" + ip), authorizePolicy));
        }

        for (Bucket bucket : buckets) {
            RateLimitDecision decision = store.tryAcquire(bucket.key(), bucket.policy());
            if (!decision.allowed()) {
                // A single generic 429 — it must not reveal which key/limit tripped. The metric is
                // tagged only by the bounded surface and tenant, never the principal.
                metrics.ingressThrottled(bucket.key().surface().name(), bucket.key().tenant());
                request.abortWith(ProblemResponse.tooManyRequests(decision.retryAfterSeconds()));
                return;
            }
        }
    }

    /** True iff the request targets the token endpoint. Matches the exact last path segment, not a
     *  substring, so a future path merely containing "token" cannot misroute bucket selection. */
    private boolean isToken(ContainerRequestContext request) {
        var segments = request.getUriInfo().getPathSegments();
        return !segments.isEmpty()
                && "token".equals(segments.get(segments.size() - 1).getPath());
    }

    /** True iff the request is a {@code POST} to the authorization endpoint (exact last segment). */
    private static boolean isAuthorizePost(ContainerRequestContext request) {
        var segments = request.getUriInfo().getPathSegments();
        return HttpMethod.POST.equals(request.getMethod())
                && !segments.isEmpty()
                && "authorize".equals(segments.get(segments.size() - 1).getPath());
    }

    /**
     * The refusal of a body the filter will not let be read, or {@code null} to read it.
     *
     * @param contentLength the request's {@code Content-Length}, or {@code null}
     * @param maxBytes      the largest body allowed
     * @return {@code 411} with no valid declared length, {@code 413} above {@code maxBytes}, else {@code null}
     */
    static Response boundedForm(String contentLength, long maxBytes) {
        if (contentLength == null || contentLength.isBlank()) {
            return ProblemResponse.lengthRequired();
        }
        long declared;
        try {
            declared = Long.parseLong(contentLength.trim());
        } catch (NumberFormatException notALength) {
            return ProblemResponse.lengthRequired();
        }
        if (declared < 0) {
            return ProblemResponse.lengthRequired();
        }
        return declared > maxBytes ? ProblemResponse.contentTooLarge(maxBytes) : null;
    }

    /** True iff the request targets the login endpoint or the hosted sign-in page, which
     *  verifies the same credential. Matches the exact last path segment. */
    private boolean isLogin(ContainerRequestContext request) {
        var segments = request.getUriInfo().getPathSegments();
        if (segments.isEmpty()) {
            return false;
        }
        String last = segments.get(segments.size() - 1).getPath();
        return "login".equals(last) || "signin".equals(last);
    }

    private static RateLimitPolicy tokenPolicy(RateLimitConfig config) {
        return new RateLimitPolicy(config.tokenCapacity(), config.tokenRefillPerMinute() / 60.0);
    }

    static RateLimitPolicy authorizePolicy(RateLimitConfig config) {
        return new RateLimitPolicy(
                config.authorizeCapacity(), config.authorizeRefillPerMinute() / 60.0);
    }

    /** First {@code X-Forwarded-For} hop, else a fixed sentinel (fail-closed to a per-tenant bucket). */
    private static String sourceIp(ContainerRequestContext request) {
        String forwarded = request.getHeaderString("X-Forwarded-For");
        if (forwarded == null || forwarded.isBlank()) {
            return "unknown";
        }
        int comma = forwarded.indexOf(',');
        String first = (comma >= 0 ? forwarded.substring(0, comma) : forwarded).trim();
        return first.isEmpty() ? "unknown" : first;
    }

    /**
     * The {@code client_id} from an HTTP-Basic {@code Authorization} header, or {@code null} if the
     * header is absent or not Basic. Parsing here never consumes the request body.
     */
    private static String basicClientId(String authorization) {
        if (authorization == null) {
            return null;
        }
        String prefix = "Basic ";
        if (!authorization.regionMatches(true, 0, prefix, 0, prefix.length())) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(authorization.substring(prefix.length()).trim());
            String pair = new String(decoded, StandardCharsets.UTF_8);
            int colon = pair.indexOf(':');
            if (colon < 0) {
                return null;
            }
            String id = pair.substring(0, colon);
            return id.isBlank() ? null : id;
        } catch (IllegalArgumentException notBase64) {
            return null;
        }
    }

    /** A key paired with the policy that governs it. */
    private record Bucket(RateLimitKey key, RateLimitPolicy policy) {
    }
}
