package dev.tessera.iam.adapter.rest.ratelimit;

import dev.tessera.iam.adapter.rest.problem.ProblemResponse;
import dev.tessera.iam.adapter.rest.ratelimit.RateLimitKey.Surface;
import dev.tessera.iam.adapter.rest.ratelimit.RateLimitStore.RateLimitDecision;
import dev.tessera.iam.adapter.rest.tenancy.TenantContext;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.core.Response;
import java.util.UUID;
import org.jboss.resteasy.reactive.server.ServerRequestFilter;
import org.jboss.resteasy.reactive.server.WithFormRead;
import org.jboss.resteasy.reactive.server.core.ResteasyReactiveRequestContext;
import org.jboss.resteasy.reactive.server.spi.ResteasyReactiveContainerRequestContext;

/**
 * The per-client bucket of a form-encoded {@code POST /authorize} (OpenID Connect Core 1.0
 * §3.1.2.1), whose {@code client_id} is in the body, not the query string.
 *
 * <p>The {@link RateLimitFilter} runs before the body is read: for this request it refuses a body
 * declared larger than {@code iam.ratelimit.authorize-form-max-bytes}, or one with no declared
 * length, and spends the per-IP backstop. Then the form is read, once, by the endpoint's own form
 * handling ({@link WithFormRead} moves this filter after it), and this filter takes the
 * {@code client_id} from that parsed form and spends the same {@code (AUTHORIZE, tenant,
 * cid:<client_id>)} bucket a {@code GET} with that {@code client_id} spends, with the same policy and
 * the same throttle metric. The endpoint then binds its parameters from the same parsed form, so
 * nothing is read twice and nothing is lost. A missing or blank {@code client_id} spends no
 * per-client bucket, as on the {@code GET}: the per-IP backstop alone holds it.
 */
public class FormClientRateLimitFilter {

    @Inject
    TenantContext tenantContext;

    @Inject
    RateLimitStore store;

    @Inject
    RateLimitMetrics metrics;

    // Resolved at request time, as in RateLimitFilter.
    @Inject
    Instance<RateLimitConfig> configInstance;

    @ServerRequestFilter(priority = Priorities.AUTHENTICATION + 100)
    @WithFormRead
    @FormClientRateLimited
    public Response filter(ResteasyReactiveContainerRequestContext request) {
        RateLimitConfig config = configInstance.get();
        if (!config.enabled()) {
            return null;
        }
        String clientId = formClientId(request);
        if (clientId == null) {
            return null;
        }
        UUID tenant = tenantContext.realmIfPresent()
                .map(realm -> realm.tenant().value())
                .orElse(null);
        RateLimitKey key = new RateLimitKey(Surface.AUTHORIZE, tenant, "cid:" + clientId);
        RateLimitDecision decision = store.tryAcquire(key, RateLimitFilter.authorizePolicy(config));
        if (decision.allowed()) {
            return null;
        }
        metrics.ingressThrottled(key.surface().name(), key.tenant());
        return ProblemResponse.tooManyRequests(decision.retryAfterSeconds());
    }

    /** The form's {@code client_id}, or {@code null} when it has none or a blank one. */
    private static String formClientId(ResteasyReactiveContainerRequestContext request) {
        if (!(request.getServerRequestContext() instanceof ResteasyReactiveRequestContext context)) {
            return null;
        }
        Object value = context.getFormParameter("client_id", true, false);
        return value instanceof String id && !id.isBlank() ? id : null;
    }
}
