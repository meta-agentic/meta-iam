package dev.tessera.iam.adapter.rest.config;

import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import java.util.List;
import java.util.Optional;

/** Reads {@code iam.oidc.scopes-offered}, failing startup on a value that is not a valid set. */
final class ScopesOffered {

    private ScopesOffered() {
    }

    /**
     * @param configured the configured values, if any
     * @return {@link ScopeCatalogue#NOT_DECLARED} when unset, else the declared installation set
     * @throws IllegalStateException if a value is not an RFC 6749 §3.3 scope token, or the list does
     *                               not hold {@code openid}
     */
    static ScopeCatalogue parse(Optional<List<String>> configured) {
        if (configured.isEmpty()) {
            return ScopeCatalogue.NOT_DECLARED;
        }
        try {
            return ScopeCatalogue.declared(configured.get());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("iam.oidc.scopes-offered is refused: " + e.getMessage(), e);
        }
    }
}
