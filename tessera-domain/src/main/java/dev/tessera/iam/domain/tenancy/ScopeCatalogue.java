package dev.tessera.iam.domain.tenancy;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * A set of scope values offered at one level (ADR-IAM-010, "A realm's scope catalogue"): the
 * installation's, or a realm's, which only narrows the installation's ({@link #narrowedBy}). The
 * effective set bounds every requested scope at the token and authorization endpoints, whatever the
 * client is registered for ({@code invalid_scope}, RFC 6749 §5.2 and §4.1.2.1), and is what discovery
 * publishes as {@code scopes_supported} where it can be exact (RFC 8414 §2, OpenID Connect Discovery
 * 1.0 §3).
 *
 * <p>A level either declares a catalogue or none. A declared one is a non-empty set of RFC 6749
 * §3.3 scope tokens that holds {@code openid}, because an OpenID Provider supports that scope
 * (OpenID Connect Discovery 1.0 §3, OpenID Connect Core 1.0 §3.1.2.1), so {@code openid} is always
 * offered. A level with none ({@linkplain #NOT_DECLARED}) narrows nothing: where no level declares
 * one, discovery publishes the {@linkplain #SERVER_DEFAULT server-wide default} and a request is
 * bounded only by the client's registration, as before catalogues existed.
 *
 * <p>Immutable; equal when both are undeclared or both declare the same values in the same order.
 */
public final class ScopeCatalogue {

    /** The scope values published for a realm that declares no catalogue. */
    public static final List<String> SERVER_DEFAULT = List.of("openid", "profile", "email");

    /** The scope every declared catalogue holds. */
    public static final String OPENID = "openid";

    /** A realm with no declared catalogue. */
    public static final ScopeCatalogue NOT_DECLARED = new ScopeCatalogue(null);

    /** The declared values in the order declared, or {@code null} when none is declared. */
    private final List<String> declared;

    private ScopeCatalogue(List<String> declared) {
        this.declared = declared;
    }

    /**
     * A declared catalogue.
     *
     * @param scopes the values, a repeated one counted once
     * @return the catalogue
     * @throws IllegalArgumentException if {@code scopes} is empty, holds a value that is not an RFC
     *                                  6749 §3.3 scope token, or does not hold {@code openid}
     */
    public static ScopeCatalogue declared(Collection<String> scopes) {
        if (scopes == null || scopes.isEmpty()) {
            throw new IllegalArgumentException("a declared scope catalogue holds at least openid");
        }
        Set<String> values = new LinkedHashSet<>();
        for (String scope : scopes) {
            if (!isScopeToken(scope)) {
                throw new IllegalArgumentException(
                        "a scope catalogue holds a value that is not a scope token (RFC 6749 §3.3)");
            }
            values.add(scope);
        }
        if (!values.contains(OPENID)) {
            throw new IllegalArgumentException("a declared scope catalogue holds openid (OpenID Connect Discovery 1.0 §3)");
        }
        return new ScopeCatalogue(List.copyOf(values));
    }

    /**
     * The catalogue as the tenant registry stores it: whitespace-separated, {@code NULL} for none.
     *
     * @param stored the stored text, or {@code null}
     * @return {@link #NOT_DECLARED} for {@code null}, else the declared catalogue
     * @throws IllegalArgumentException if the stored text is not a valid catalogue
     */
    public static ScopeCatalogue fromStored(String stored) {
        if (stored == null) {
            return NOT_DECLARED;
        }
        if (stored.isBlank()) {
            throw new IllegalArgumentException("a stored scope catalogue is NULL or holds at least openid");
        }
        return declared(List.of(stored.strip().split("\\s+")));
    }

    /** RFC 6749 §3.3: {@code scope-token = 1*( %x21 / %x23-5B / %x5D-7E )}. */
    public static boolean isScopeToken(String scope) {
        return scope != null && !scope.isEmpty()
                && scope.chars().allMatch(c -> c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E));
    }

    /**
     * This set narrowed by an inner level's: their intersection, in this set's order. A level that
     * declares none narrows nothing, so the result is the other one. The result holds {@code openid}
     * whenever both are declared, since each does.
     *
     * @param inner the inner level's catalogue (never {@code null})
     * @return the effective catalogue
     */
    public ScopeCatalogue narrowedBy(ScopeCatalogue inner) {
        if (inner == null) {
            throw new IllegalArgumentException("inner must not be null");
        }
        if (declared == null) {
            return inner;
        }
        if (inner.declared == null) {
            return this;
        }
        return new ScopeCatalogue(declared.stream().filter(inner.declared::contains).toList());
    }

    /** Whether this level declares a catalogue. */
    public boolean isDeclared() {
        return declared != null;
    }

    /**
     * Whether a request may name {@code scope} in this realm. With no declared catalogue every
     * value passes here, and the client's registration alone bounds the request.
     */
    public boolean permits(String scope) {
        return declared == null || declared.contains(scope);
    }

    /** Whether every one of {@code scopes} is {@linkplain #permits permitted}. */
    public boolean permitsAll(Collection<String> scopes) {
        return declared == null || declared.containsAll(scopes);
    }

    /**
     * What the realm's discovery document publishes as {@code scopes_supported}: the declared
     * values, or {@link #SERVER_DEFAULT} when none is declared.
     */
    public List<String> published() {
        return declared == null ? SERVER_DEFAULT : declared;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ScopeCatalogue that && java.util.Objects.equals(declared, that.declared);
    }

    @Override
    public int hashCode() {
        return java.util.Objects.hashCode(declared);
    }

    @Override
    public String toString() {
        return declared == null ? "ScopeCatalogue[not declared]" : "ScopeCatalogue" + declared;
    }
}
