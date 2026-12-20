package dev.tessera.iam.adapter.rest.support;

import dev.tessera.iam.adapter.rest.ratelimit.RateLimitMetrics;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Records every ingress throttle the limiter reports, so a test can see the surface it was tagged
 * with. Off unless a test profile enables it.
 */
@Alternative
@ApplicationScoped
public class RecordingRateLimitMetrics implements RateLimitMetrics {

    /** One throttled request: the surface it was tagged with and its tenant. */
    public record Throttled(String surface, UUID tenant) {
    }

    private final List<Throttled> throttled = new CopyOnWriteArrayList<>();

    /**
     * @param tenant the tenant
     * @return the surfaces throttled for that tenant, in order
     */
    public List<String> surfacesThrottled(UUID tenant) {
        return throttled.stream().filter(t -> tenant.equals(t.tenant())).map(Throttled::surface).toList();
    }

    @Override
    public void ingressThrottled(String surface, UUID tenant) {
        throttled.add(new Throttled(surface, tenant));
    }

    @Override
    public void trackingTableFull() {
        // Not under test.
    }

    @Override
    public void credentialThrottled(UUID tenant) {
        // Not under test.
    }

    @Override
    public void credentialTableFull() {
        // Not under test.
    }
}
