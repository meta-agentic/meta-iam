package dev.tessera.iam.adapter.rest.support;

import io.quarkus.test.Mock;
import io.smallrye.mutiny.Uni;
import dev.tessera.iam.application.port.out.ClientRepositoryPort;
import dev.tessera.iam.domain.client.Client;
import dev.tessera.iam.domain.client.ClientAuthMethod;
import dev.tessera.iam.domain.client.ClientId;
import dev.tessera.iam.domain.client.ConfidentialClient;
import dev.tessera.iam.domain.client.PublicClient;
import dev.tessera.iam.domain.client.SenderConstraint;
import dev.tessera.iam.domain.client.SignInTheme;
import dev.tessera.iam.domain.client.grant.AuthorizationCode;
import dev.tessera.iam.domain.client.grant.ClientCredentials;
import dev.tessera.iam.domain.client.grant.GrantType;
import dev.tessera.iam.domain.client.grant.RefreshToken;
import dev.tessera.iam.domain.tenancy.RealmKey;
import jakarta.enterprise.context.ApplicationScoped;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Test double for {@link ClientRepositoryPort} (the persistence-backed repository is owned
 * elsewhere). Resolves two fixed clients used by the flow tests:
 * <ul>
 *   <li>{@code public-spa} — a {@link PublicClient} allowed the authorization-code grant
 *       (PKCE-only, no secret);</li>
 *   <li>{@code confidential-web} — a {@link ConfidentialClient} that authenticates with a
 *       {@code client_secret} (verified by {@link FakeClientSecretVerifier});</li>
 *   <li>{@code no-code-client} — a confidential client that is <em>not</em> allowed the
 *       authorization-code grant, to exercise the {@code unauthorized_client} path;</li>
 *   <li>the workload-identity clients of {@link FakeWorkloads}, in {@link #MACHINE_TENANT} only.</li>
 * </ul>
 * Every confidential client above is registered {@code mtls} (the test profile believes the
 * certificate header), so those tests bind to {@link TestClientCertificate}. The sender-constraint
 * tests use {@link #CONFIDENTIAL_DPOP_CLIENT_ID} ({@code dpop}) and
 * {@link #CONFIDENTIAL_UNBOUND_CLIENT_ID} ({@code none}).
 * Any other {@code client_id} resolves to {@code null} (unknown client). Resolution ignores
 * the realm beyond requiring it (a single test realm is used).
 */
@Mock
@ApplicationScoped
public class FakeClientRepository implements ClientRepositoryPort {

    /**
     * The scopes the code-grant test clients register for tokens issued for a person, besides
     * {@code openid}. {@code admin.all} is deliberately absent: the scope tests ask for it.
     */
    public static final Set<String> USER_SCOPES =
            Set.of("profile", "email", "address", "phone", "offline_access", "custom.scope");

    public static final String PUBLIC_CLIENT_ID = "public-spa";
    public static final String CONFIDENTIAL_CLIENT_ID = "confidential-web";
    public static final String NO_CODE_CLIENT_ID = "no-code-client";
    /** A secret confidential client registered {@code dpop}, for the code and client_credentials grants. */
    public static final String CONFIDENTIAL_DPOP_CLIENT_ID = "confidential-dpop";
    /** A secret confidential client registered {@code none}, for the code and client_credentials grants. */
    public static final String CONFIDENTIAL_UNBOUND_CLIENT_ID = "confidential-unbound";

    /** A public client additionally permitted the refresh-token grant (for the refresh flow). */
    public static final String REFRESH_CLIENT_ID = "refresh-spa";

    /**
     * A {@code client_credentials} service client, registered only in {@link #MACHINE_TENANT}: under
     * any other tenant it does not exist, as under the real registry's row-level security.
     */
    public static final String MACHINE_CLIENT_ID = "machine-service";
    public static final String MACHINE_TENANT = "6f1c2a64-5d1e-4f0a-9a43-0c2b8e7d4a11";
    public static final ClientId MACHINE_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000e0"));
    public static final Set<String> MACHINE_SCOPES = new LinkedHashSet<>(List.of("orders.read", "orders.write"));
    /** The one API the machine and workload clients are registered for: their tokens name it with no {@code resource}. */
    public static final String ORDERS_API = "https://orders.example";
    public static final Set<String> MACHINE_AUDIENCES = Set.of(ORDERS_API);
    public static final List<String> MACHINE_ROLES = List.of("ops", "reader");

    /** A {@code client_credentials} client of {@link #MACHINE_TENANT} that authenticates by {@code private_key_jwt}. */
    public static final String KEYED_CLIENT_ID = "keyed-service";
    public static final ClientId KEYED_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000f0"));

    /** Stable resolved identity for the confidential client (used by the secret verifier). */
    public static final ClientId CONFIDENTIAL_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000c0"));

    /** Confidential clients holding {@link FakeClientSecretVerifier#CORRECT_SECRET}, each registered for one method. */
    public static final String BASIC_ONLY_CLIENT_ID = "basic-only";
    public static final String POST_ONLY_CLIENT_ID = "post-only";
    /** An mTLS client with a secret hash stored against it, which must never authenticate by it. */
    public static final String MTLS_WITH_SECRET_CLIENT_ID = "mtls-with-secret";

    /** Public clients whose registrations name a theme: the two the test themes hold, and one they do not. */
    public static final String ACME_THEME_CLIENT_ID = "acme-spa";
    public static final String ZENITH_THEME_CLIENT_ID = "zenith-spa";
    public static final String MISSING_THEME_CLIENT_ID = "lost-theme-spa";
    /** A public client naming the theme that attacks its own page (SignInPageBrowserIT). */
    public static final String HOSTILE_THEME_CLIENT_ID = "hostile-theme-spa";

    private static final ClientId PUBLIC_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000a0"));
    private static final ClientId NO_CODE_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000b0"));
    private static final ClientId REFRESH_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000d0"));

    private static final Set<GrantType> CODE_GRANT = Set.of(new AuthorizationCode());
    private static final Set<GrantType> CODE_AND_REFRESH =
            Set.of(new AuthorizationCode(), new RefreshToken());
    private static final Set<GrantType> ONLY_CLIENT_CREDENTIALS = Set.of(new ClientCredentials());

    /** The one resource every code-grant client may obtain tokens for (ADR-IAM-009 D3). */
    public static final String USER_API = "https://api.client.example";
    public static final Set<String> USER_AUDIENCES = Set.of(USER_API);

    /**
     * A {@code client_credentials} client of {@link #MACHINE_TENANT} registered for two audiences,
     * {@link #ORDERS_API} and {@link #USER_API}, so it must name one with {@code resource} (ADR-IAM-009
     * rule A1). {@link #USER_API} is the resource {@link #CONFIDENTIAL_CLIENT_ID} is, so introspection
     * by that client tells a token for one from a token for the other.
     */
    public static final String MULTI_AUDIENCE_CLIENT_ID = "multi-audience-service";
    public static final ClientId MULTI_AUDIENCE_IDENTITY =
            new ClientId(UUID.fromString("00000000-0000-0000-0000-0000000000e1"));
    public static final Set<String> MULTI_AUDIENCES = new LinkedHashSet<>(List.of(ORDERS_API, USER_API));

    /** A public client with the code and refresh grants registered for two resources. */
    public static final String TWO_RESOURCE_CLIENT_ID = "public-two-resources";
    public static final ClientId TWO_RESOURCE_IDENTITY = ClientId.generate();
    public static final String API_A = "https://a.api.example";
    public static final String API_B = "https://b.api.example";

    /** A public code-grant client registered for no resource: it obtains no token for a person. */
    public static final String NO_AUDIENCE_CLIENT_ID = "public-no-audience";

    /**
     * The UserInfo endpoint as a resource (ADR-IAM-009 D3): the audience a person's token names to be
     * read at {@code /userinfo}.
     */
    public static final String USERINFO = "https://issuer.test.example/userinfo";
    /** A public client whose person tokens are for {@link #USERINFO}: DPoP-bound. */
    public static final String USERINFO_SPA_CLIENT_ID = "userinfo-spa";
    /**
     * A secret confidential client on {@code mtls} whose person tokens, and whose
     * {@code client_credentials} tokens, are for {@link #USERINFO}.
     */
    public static final String USERINFO_WEB_CLIENT_ID = "userinfo-web";
    /**
     * A public client like {@link #USERINFO_SPA_CLIENT_ID} whose registration a test changes after a
     * token was issued: its {@code grants_valid_after} and its registered person scopes.
     */
    public static final String USERINFO_MUTABLE_CLIENT_ID = "userinfo-mutable";
    private static final ClientId USERINFO_SPA_IDENTITY = ClientId.generate();
    private static final ClientId USERINFO_MUTABLE_IDENTITY = ClientId.generate();
    private static volatile Instant mutableGrantsValidAfter;
    private static volatile Set<String> mutableUserScopes = USER_SCOPES;

    /** From now on, {@link #USERINFO_MUTABLE_CLIENT_ID} refuses grants issued before {@code after}. */
    public static void revokeMutableClientGrants(Instant after) {
        mutableGrantsValidAfter = after;
    }

    /** From now on, {@link #USERINFO_MUTABLE_CLIENT_ID} registers only {@code scopes} for a person. */
    public static void narrowMutableClientScopes(Set<String> scopes) {
        mutableUserScopes = Set.copyOf(scopes);
    }

    /** {@link #USERINFO_MUTABLE_CLIENT_ID} as it was registered. */
    public static void resetMutableClient() {
        mutableGrantsValidAfter = null;
        mutableUserScopes = USER_SCOPES;
    }

    /** The redirect URI the flow tests use; registered for every fake client. */
    public static final String REDIRECT_URI = "https://client.example/callback";
    private static final Set<String> REDIRECTS = Set.of(REDIRECT_URI);

    /** The post-logout redirect URI registered for the two public clients (and no other URI). */
    public static final String POST_LOGOUT_REDIRECT_URI = "https://client.example/signed-out";
    private static final Set<String> POST_LOGOUT_REDIRECTS = Set.of(POST_LOGOUT_REDIRECT_URI);

    @Override
    public Uni<Client> findByClientId(RealmKey realm, String clientId) {
        if (realm == null) {
            throw new IllegalArgumentException("realm must not be null");
        }
        Client client = switch (clientId == null ? "" : clientId) {
            case PUBLIC_CLIENT_ID -> new PublicClient(
                    PUBLIC_IDENTITY, realm, CODE_GRANT, REDIRECTS, POST_LOGOUT_REDIRECTS, null, USER_SCOPES,
                    USER_AUDIENCES);
            case CONFIDENTIAL_CLIENT_ID -> new ConfidentialClient(
                    CONFIDENTIAL_IDENTITY, realm, CODE_GRANT, ClientAuthMethod.CLIENT_SECRET_POST, REDIRECTS,
                    Set.of(), Set.of(), List.of(), Set.of(), null, USER_SCOPES, USER_AUDIENCES,
                    // The resource it is (ADR-IAM-009 D3): it introspects tokens issued for USER_API.
                    USER_API, SenderConstraint.MTLS);
            case CONFIDENTIAL_DPOP_CLIENT_ID -> secretClient(realm, SenderConstraint.DPOP);
            case CONFIDENTIAL_UNBOUND_CLIENT_ID -> secretClient(realm, SenderConstraint.NONE);
            case NO_CODE_CLIENT_ID -> mtls(NO_CODE_IDENTITY, realm, ONLY_CLIENT_CREDENTIALS, ClientAuthMethod.CLIENT_SECRET_POST, REDIRECTS,
                    Set.of(), Set.of(), List.of());
            case REFRESH_CLIENT_ID -> new PublicClient(
                    REFRESH_IDENTITY, realm, CODE_AND_REFRESH, REDIRECTS, POST_LOGOUT_REDIRECTS, null, USER_SCOPES,
                    USER_AUDIENCES);
            case NO_AUDIENCE_CLIENT_ID -> new PublicClient(
                    ClientId.generate(), realm, CODE_GRANT, REDIRECTS, Set.of(), null, USER_SCOPES, Set.of());
            case TWO_RESOURCE_CLIENT_ID -> new PublicClient(
                    TWO_RESOURCE_IDENTITY, realm, CODE_AND_REFRESH, REDIRECTS, POST_LOGOUT_REDIRECTS, null,
                    USER_SCOPES, Set.of(API_A, API_B));
            case MACHINE_CLIENT_ID -> MACHINE_TENANT.equals(realm.tenant().value().toString())
                    ? mtls(MACHINE_IDENTITY, realm, ONLY_CLIENT_CREDENTIALS,
                            ClientAuthMethod.CLIENT_SECRET_BASIC, Set.of(), MACHINE_SCOPES, MACHINE_AUDIENCES, MACHINE_ROLES)
                    : null;
            case MULTI_AUDIENCE_CLIENT_ID -> MACHINE_TENANT.equals(realm.tenant().value().toString())
                    ? mtls(MULTI_AUDIENCE_IDENTITY, realm, ONLY_CLIENT_CREDENTIALS,
                            ClientAuthMethod.CLIENT_SECRET_BASIC, Set.of(), MACHINE_SCOPES, MULTI_AUDIENCES, MACHINE_ROLES)
                    : null;
            case KEYED_CLIENT_ID -> MACHINE_TENANT.equals(realm.tenant().value().toString())
                    ? mtls(KEYED_IDENTITY, realm, ONLY_CLIENT_CREDENTIALS,
                            ClientAuthMethod.PRIVATE_KEY_JWT, Set.of(), MACHINE_SCOPES, MACHINE_AUDIENCES, MACHINE_ROLES)
                    : null;
            case BASIC_ONLY_CLIENT_ID -> byMethod(realm, ClientAuthMethod.CLIENT_SECRET_BASIC);
            case POST_ONLY_CLIENT_ID -> byMethod(realm, ClientAuthMethod.CLIENT_SECRET_POST);
            case MTLS_WITH_SECRET_CLIENT_ID -> byMethod(realm, ClientAuthMethod.MTLS);
            case USERINFO_SPA_CLIENT_ID -> new PublicClient(
                    USERINFO_SPA_IDENTITY, realm, CODE_GRANT, REDIRECTS, Set.of(), null, USER_SCOPES, Set.of(USERINFO));
            case USERINFO_WEB_CLIENT_ID -> new ConfidentialClient(CONFIDENTIAL_IDENTITY, realm,
                    Set.of(new AuthorizationCode(), new ClientCredentials()), ClientAuthMethod.CLIENT_SECRET_POST,
                    REDIRECTS, MACHINE_SCOPES, Set.of(USERINFO), MACHINE_ROLES, Set.of(), null, USER_SCOPES,
                    Set.of(USERINFO), null, SenderConstraint.MTLS);
            case USERINFO_MUTABLE_CLIENT_ID -> new PublicClient(USERINFO_MUTABLE_IDENTITY, realm, CODE_GRANT, REDIRECTS,
                    Set.of(), null, mutableUserScopes, Set.of(USERINFO), mutableGrantsValidAfter);
            case ACME_THEME_CLIENT_ID -> themed(realm, "acme");
            case ZENITH_THEME_CLIENT_ID -> themed(realm, "zenith");
            case MISSING_THEME_CLIENT_ID -> themed(realm, "gone");
            case HOSTILE_THEME_CLIENT_ID -> themed(realm, "hostile");
            default -> workload(realm, clientId);
        };
        return Uni.createFrom().item(client);
    }

    private static Client byMethod(RealmKey realm, ClientAuthMethod method) {
        return new ConfidentialClient(CONFIDENTIAL_IDENTITY, realm,
                Set.of(new AuthorizationCode(), new ClientCredentials(), new RefreshToken()), method, REDIRECTS,
                MACHINE_SCOPES, MACHINE_AUDIENCES, MACHINE_ROLES, Set.of(), null, USER_SCOPES, USER_AUDIENCES, USER_API,
                SenderConstraint.MTLS);
    }

    private static Client secretClient(RealmKey realm, SenderConstraint mode) {
        return new ConfidentialClient(CONFIDENTIAL_IDENTITY, realm,
                Set.of(new AuthorizationCode(), new ClientCredentials()), ClientAuthMethod.CLIENT_SECRET_POST, REDIRECTS,
                MACHINE_SCOPES, MACHINE_AUDIENCES, MACHINE_ROLES, Set.of(), null, USER_SCOPES, USER_AUDIENCES, null, mode);
    }

    /** A {@code client_credentials} registration on {@code mtls}. */
    private static ConfidentialClient mtls(ClientId id, RealmKey realm, Set<GrantType> grants, ClientAuthMethod method,
            Set<String> redirects, Set<String> scopes, Set<String> audiences, List<String> roles) {
        return new ConfidentialClient(id, realm, grants, method, redirects, scopes, audiences, roles, Set.of(), null,
                Set.of(), Set.of(), null, SenderConstraint.MTLS);
    }

    private static Client themed(RealmKey realm, String theme) {
        return new PublicClient(PUBLIC_IDENTITY, realm, CODE_GRANT, REDIRECTS, Set.of(), new SignInTheme(theme), USER_SCOPES,
                USER_AUDIENCES);
    }

    /** A {@link FakeWorkloads} client, registered only in {@link #MACHINE_TENANT}. */
    private static Client workload(RealmKey realm, String clientId) {
        FakeWorkloads.Workload workload = FakeWorkloads.byClientId(clientId);
        return workload != null && MACHINE_TENANT.equals(realm.tenant().value().toString())
                ? mtls(workload.id(), realm, ONLY_CLIENT_CREDENTIALS,
                        ClientAuthMethod.WORKLOAD_IDENTITY, Set.of(), MACHINE_SCOPES, MACHINE_AUDIENCES, MACHINE_ROLES)
                : null;
    }
}
