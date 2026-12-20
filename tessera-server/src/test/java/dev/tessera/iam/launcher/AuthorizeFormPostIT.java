package dev.tessera.iam.launcher;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.nullValue;

import dev.tessera.iam.adapter.rest.session.SessionCookies;
import dev.tessera.iam.adapter.rest.signin.SignInCookies;
import io.quarkus.test.common.QuarkusTestResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.config.RedirectConfig;
import io.restassured.config.RestAssuredConfig;
import io.restassured.response.Response;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A relying party on its own domain posts the authorization request (OpenID Connect Core 1.0
 * §3.1.2.1): the browser navigates top-level to {@code POST /authorize} with a form body and sends
 * the relying party's {@code Origin}, which is not in the CORS allow-list. The full assembly boots
 * over PostgreSQL with a first-boot client and user, and the request is answered as a navigation:
 * signed out it continues through the hosted sign-in page to a code, signed in it is answered with a
 * code at once. No response along the way opens anything cross-origin.
 */
@QuarkusTest
@TestProfile(AuthorizeFormPostIT.Profile.class)
@QuarkusTestResource(value = PostgresLauncherTestResource.class, restrictToAnnotatedClass = true)
@DisplayName("POST /authorize from a relying party's own origin is a navigation, answered with a code")
class AuthorizeFormPostIT {

    static final String TENANT = "6e1d2b3c-8f50-4d4b-ac9e-20304f5e6c7d";
    static final String CLIENT_ID = "rp-web";
    static final String REDIRECT_URI = "https://rp.example/callback";
    static final String RP_ORIGIN = "https://rp.example";
    static final String USERNAME = "alice";
    static final String PASSWORD = "correct horse battery staple";

    private static final Pattern CSRF = Pattern.compile("name=\"csrf\" value=\"([^\"]+)\"");

    /** A single-tenant deployment with a first-boot client and user; no CORS origin is listed. */
    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            Map<String, String> config = new HashMap<>(new DatabaseBackedProfile().getConfigOverrides());
            config.put("iam.tenancy.fixed-tenant", TENANT);
            config.put("iam.bootstrap.enabled", "true");
            config.put("iam.bootstrap.client.id", CLIENT_ID);
            config.put("iam.bootstrap.client.secret", "a-client-secret-for-the-test-only");
            config.put("iam.bootstrap.client.redirect-uris", REDIRECT_URI);
            config.put("iam.bootstrap.user.username", USERNAME);
            config.put("iam.bootstrap.user.password", PASSWORD);
            return config;
        }
    }

    @ConfigProperty(name = "iam.oidc.issuer")
    String issuer;

    @ConfigProperty(name = "quarkus.datasource.jdbc.url")
    String jdbcUrl;

    private static boolean registered;

    /**
     * First boot registers no resource for tokens issued for a person, and the authorization request
     * needs one: written once as the administrative role, as an operator registers it.
     */
    @BeforeEach
    void resourceForPersonTokens() throws SQLException {
        if (registered) {
            return;
        }
        try (Connection migrator = DriverManager.getConnection(jdbcUrl, "iam_migrator", "iam_migrator")) {
            migrator.setAutoCommit(false);
            try (PreparedStatement bind = migrator.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
                bind.setString(1, TENANT);
                bind.execute();
            }
            try (PreparedStatement update = migrator.prepareStatement(
                    "UPDATE oauth_client SET user_audiences = ? WHERE client_key = ?")) {
                update.setString(1, "https://api.rp.example");
                update.setString(2, CLIENT_ID);
                assertThat(update.executeUpdate()).isEqualTo(1);
            }
            migrator.commit();
        }
        registered = true;
    }

    private static RestAssuredConfig noFollow() {
        return RestAssuredConfig.config().redirect(RedirectConfig.redirectConfig().followRedirects(false));
    }

    private static Map<String, String> request(String state) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("response_type", "code");
        params.put("client_id", CLIENT_ID);
        params.put("redirect_uri", REDIRECT_URI);
        params.put("scope", "openid");
        params.put("state", state);
        params.put("code_challenge", s256("a-pkce-verifier-that-is-long-enough-for-rfc-7636-" + state));
        params.put("code_challenge_method", "S256");
        return params;
    }

    private static Response postFromTheRelyingParty(Map<String, String> params, String session) {
        var request = given().config(noFollow())
                .header("Origin", RP_ORIGIN)
                .header("Sec-Fetch-Site", "cross-site")
                .header("Sec-Fetch-Mode", "navigate")
                .contentType("application/x-www-form-urlencoded")
                .formParams(params);
        if (session != null) {
            request.cookie(SessionCookies.NAME, session);
        }
        Response response = request.when().post("/authorize");
        assertOpensNothingCrossOrigin(response);
        return response;
    }

    private static void assertOpensNothingCrossOrigin(Response response) {
        response.then()
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue());
    }

    private static String csrfOf(Response page) {
        Matcher m = CSRF.matcher(page.asString());
        assertThat(m.find()).as("the page carries a synchronizer token").isTrue();
        return m.group(1);
    }

    private static Map<String, String> queryOf(String location) {
        Map<String, String> query = new HashMap<>();
        String raw = URI.create(location).getRawQuery();
        if (raw == null) {
            return query;
        }
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            query.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
        }
        return query;
    }

    private static String s256(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The hosted page's own same-origin form post, as the browser sends it. */
    private static Response samePagePost(String path, String binding, Map<String, String> form) {
        Response response = given().config(noFollow())
                .header("Sec-Fetch-Site", "same-origin")
                .cookie(SignInCookies.NAME, binding)
                .contentType("application/x-www-form-urlencoded")
                .formParams(form)
                .when().post(path);
        assertOpensNothingCrossOrigin(response);
        return response;
    }

    /** The final redirect of a sign-in, and the session the sign-in established. */
    private record SignedIn(Response answered, String session) {
    }

    /**
     * Signs in through the hosted page from a signed-out form post, allowing the consent step when
     * the page asks for it.
     */
    private static SignedIn signInFromAFormPost(String state) {
        Response parked = postFromTheRelyingParty(request(state), null);
        assertThat(parked.statusCode()).as("parked: %s", parked.getHeader("Location")).isEqualTo(303);
        URI location = URI.create(parked.getHeader("Location"));
        assertThat(location.getPath()).isEqualTo("/signin");
        String txn = queryOf(location.toString()).get("txn");
        String binding = parked.getCookie(SignInCookies.NAME);
        assertThat(binding).isNotBlank();

        Map<String, String> credentials = new LinkedHashMap<>();
        credentials.put("txn", txn);
        credentials.put("csrf", csrfOf(page(txn, binding)));
        credentials.put("username", USERNAME);
        credentials.put("password", PASSWORD);
        Response signedIn = samePagePost("/signin", binding, credentials);
        String session = signedIn.getCookie(SessionCookies.NAME);
        if (signedIn.statusCode() == 303) {
            return new SignedIn(signedIn, session);
        }
        // The consent step, which the sign-in answers with: the user allows.
        signedIn.then().statusCode(200);
        Map<String, String> allow = new LinkedHashMap<>();
        allow.put("txn", txn);
        allow.put("csrf", csrfOf(signedIn));
        allow.put("decision", "allow");
        Response allowed = samePagePost("/signin/consent", binding, allow);
        allowed.then().statusCode(303);
        return new SignedIn(allowed, session);
    }

    private static Response page(String txn, String binding) {
        Response page = given().config(noFollow())
                .cookie(SignInCookies.NAME, binding)
                .queryParam("txn", txn)
                .when().get("/signin");
        page.then().statusCode(200);
        return page;
    }

    private void assertCode(Response answered, String state) {
        assertThat(answered.getHeader("Location")).startsWith(REDIRECT_URI + "?");
        assertThat(queryOf(answered.getHeader("Location")))
                .containsEntry("state", state)
                .containsEntry("iss", issuer.replaceAll("/+$", ""))
                .containsKey("code")
                .doesNotContainKey("error");
    }

    @Test
    @DisplayName("signed out: the post continues through the hosted sign-in page and is answered with a code")
    void signedOutFormPostContinuesThroughSignIn() {
        assertCode(signInFromAFormPost("state-signed-out").answered(), "state-signed-out");
    }

    @Test
    @DisplayName("signed in: the post is answered with a code at once")
    void signedInFormPostGetsACode() {
        String session = signInFromAFormPost("state-first").session();
        assertThat(session).as("signing in established a session").isNotBlank();

        Response answered = postFromTheRelyingParty(request("state-signed-in"), session);
        answered.then().statusCode(302);
        assertCode(answered, "state-signed-in");
    }
}
