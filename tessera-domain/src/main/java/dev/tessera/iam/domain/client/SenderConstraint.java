// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.domain.client;

/**
 * How a client's access tokens are bound to a key the client holds (ADR-IAM-009 D1): its
 * registered mode, stored in {@code oauth_client.sender_constraint}. A request never selects it.
 *
 * <p>Which client may hold which mode is the rule the database's {@code CHECK} constraints repeat
 * and {@link #permits(ClientAuthMethod)} decides for a confidential client: a public client is always {@link #DPOP}, an
 * mTLS-authenticated client is always {@link #MTLS}, and a workload-identity client is never
 * {@link #NONE}.
 */
public enum SenderConstraint {

    /** A DPoP proof on every token request (RFC 9449): {@code cnf.jkt}, {@code token_type} {@code DPoP}. */
    DPOP("dpop"),

    /** The client certificate tessera believes (RFC 8705): {@code cnf["x5t#S256"]}, {@code token_type} {@code Bearer}. */
    MTLS("mtls"),

    /**
     * No binding: an unbound {@code Bearer} token. Only for a confidential client the operator
     * declared so, while {@code iam.security.allow-unbound-clients} is on, under {@code standard}.
     */
    NONE("none");

    private final String wireName;

    SenderConstraint(String wireName) {
        this.wireName = wireName;
    }

    /** The name stored in {@code oauth_client.sender_constraint} and used in configuration. */
    public String wireName() {
        return wireName;
    }

    /**
     * The mode a client gets when nobody chose another: {@link #MTLS} for a client that
     * authenticates by mTLS, the only mode it may hold, and {@link #DPOP} for every other, the
     * strictest mode usable on every deployment (ADR-IAM-009 D1 and D4).
     *
     * @param authMethod how the client authenticates (never {@code null})
     * @return the default mode
     */
    public static SenderConstraint defaultFor(ClientAuthMethod authMethod) {
        if (authMethod == null) {
            throw new IllegalArgumentException("authMethod must not be null");
        }
        return authMethod == ClientAuthMethod.MTLS ? MTLS : DPOP;
    }

    /**
     * Whether a confidential client authenticating by {@code authMethod} may hold this mode.
     *
     * @param authMethod how the client authenticates (never {@code null})
     * @return {@code false} for {@link #DPOP} or {@link #NONE} on an mTLS-authenticated client, and
     *         for {@link #NONE} on a workload-identity client
     */
    public boolean permits(ClientAuthMethod authMethod) {
        if (authMethod == null) {
            throw new IllegalArgumentException("authMethod must not be null");
        }
        return switch (authMethod) {
            case MTLS -> this == MTLS;
            case WORKLOAD_IDENTITY -> this != NONE;
            case PRIVATE_KEY_JWT, CLIENT_SECRET_BASIC, CLIENT_SECRET_POST -> true;
        };
    }

    /**
     * Parses a stored or configured mode.
     *
     * @throws IllegalArgumentException if the name is not a known mode
     */
    public static SenderConstraint fromWireName(String name) {
        for (SenderConstraint mode : values()) {
            if (mode.wireName.equals(name)) {
                return mode;
            }
        }
        throw new IllegalArgumentException("Unknown sender constraint: " + name);
    }
}
