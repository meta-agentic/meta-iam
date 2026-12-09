package dev.tessera.iam.adapter.rest.config;

import dev.tessera.iam.domain.tenancy.SecurityProfile;
import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import java.util.Optional;

/**
 * Deployment-wide security settings (ADR-IAM-010 D2 and D3).
 */
@ConfigMapping(prefix = "iam.security")
public interface SecurityConfig {

    /**
     * The lowest security profile this deployment serves, as its registry name. A tenant stored
     * below it is refused at use. Only {@code standard} is accepted until {@code fapi2} is built:
     * any other value fails startup.
     */
    @WithDefault("standard")
    String minimumProfile();

    /**
     * Whether a confidential client registered with the sender constraint {@code none} may be
     * issued unbound tokens (ADR-IAM-009 D1, ADR-IAM-010 D3). Off by default: then a client declared
     * {@code none} fails startup, and one stored as {@code none} is refused at use. Even on, it never
     * applies to a public client, a workload-identity client, or a tenant on {@code fapi2}.
     */
    @WithDefault("false")
    boolean allowUnboundClients();

    /**
     * The operator's security declaration file (ADR-IAM-009 D5), or empty for none. It is read and
     * applied by the tenant-registration step of the persistence module, as the administrative
     * database role, so nothing here reads it; it is declared so the property belongs to this
     * mapping.
     */
    Optional<String> declarationFile();

    /** The largest security declaration file read, in bytes; a larger one fails startup. */
    @WithDefault("1048576")
    long declarationMaxBytes();

    /**
     * The parsed minimum.
     *
     * @throws IllegalStateException if the value is unknown or names a profile that is not available
     */
    default SecurityProfile minimum() {
        SecurityProfile profile;
        try {
            profile = SecurityProfile.fromWireName(minimumProfile().trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(
                    "iam.security.minimum-profile must be a known profile, got: " + minimumProfile(), e);
        }
        if (!profile.isAvailable()) {
            throw new IllegalStateException("iam.security.minimum-profile=" + profile.wireName()
                    + " is not available yet: only standard can be served");
        }
        return profile;
    }
}
