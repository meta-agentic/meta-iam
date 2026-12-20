package dev.tessera.iam.adapter.rest.ratelimit;

import jakarta.ws.rs.NameBinding;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a resource method whose {@code client_id} arrives in a form body: the
 * {@link FormClientRateLimitFilter} reads it from the form, once the form is read, and spends the
 * request's per-client bucket, as the {@link RateLimitFilter} does from the query string of a
 * {@code GET}.
 *
 * <p>A separate binding from {@link RateLimited} because the filter it binds needs the form read
 * before it runs: put on a method, it makes that method read its form ahead of the filter, so it
 * goes only on a method that reads its parameters from a form anyway ({@code POST /authorize}).
 */
@NameBinding
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface FormClientRateLimited {
}
