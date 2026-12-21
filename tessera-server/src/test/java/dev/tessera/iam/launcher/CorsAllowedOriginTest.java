package dev.tessera.iam.launcher;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ExtractableResponse;
import io.restassured.response.Response;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Positive counterpart to the deny-by-default checks in {@link EdgeSecurityBaselineTest}: with a
 * configured allow-list, a request from a listed origin is allowed and the origin is echoed in
 * {@code Access-Control-Allow-Origin}. This guards the {@code TESSERA_CORS_ORIGINS} wiring against a
 * silent regression where a typo (or a broken property binding) would deny every cross-origin call.
 *
 * <p>The same allow-list must never open the authorization endpoint (RFC 9700 §2.6): with the
 * origin configured, {@code /authorize} answers no preflight or request with an allow-origin, while
 * the endpoints a browser client legitimately calls cross-origin keep the configured policy.
 */
@QuarkusTest
@TestProfile(CorsAllowedOriginTest.AllowedOriginProfile.class)
@DisplayName("Edge security baseline — CORS allows a configured origin")
class CorsAllowedOriginTest {

    // /q/health: an always-on, tenant-unscoped route, so CORS/edge behaviour is isolated
    // from any protocol endpoint's own X-Tenant-Id requirement. Health/metrics routes still
    // go through the same global Vert.x HTTP CORS/security-header policy as every other route.
    private static final String ENDPOINT = "/q/health";
    private static final String ALLOWED_ORIGIN = "https://app.example";

    public static class AllowedOriginProfile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("quarkus.http.cors.origins", ALLOWED_ORIGIN);
        }
    }

    @Test
    @DisplayName("a listed origin is echoed in Access-Control-Allow-Origin")
    void corsAllowsListedOrigin() {
        given()
                .header("Origin", ALLOWED_ORIGIN)
                .when()
                .get(ENDPOINT)
                .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", equalTo(ALLOWED_ORIGIN));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
        "/token", "/introspect", "/revoke", "/userinfo", "/.well-known/openid-configuration", "/jwks",
        "/.well-known/jwks.json"
    })
    @DisplayName("a listed-origin preflight to a cross-origin endpoint keeps the configured policy")
    void corsPreflightAllowsListedOriginOnProtocolEndpoints(String path) {
        given()
                .header("Origin", ALLOWED_ORIGIN)
                .header("Access-Control-Request-Method", "POST")
                .when()
                .options(path)
                .then()
                .statusCode(200)
                .header("Access-Control-Allow-Origin", equalTo(ALLOWED_ORIGIN));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/authorize", "/authorize/", "/authorize;x=1", "/authorize;x=1/",
        "/authorize;x=%2Fy", "/authorize;x=a%2Fb", "/authorize;x=%2F..", "/authorize;%2F..",
        "/authorize;x=%2e%2e%2Fy", "/authorize;x=+%2Fy", "/authorize%2F;x=1"})
    @DisplayName("a listed-origin preflight to /authorize gets no allow-origin (RFC 9700 §2.6)")
    void corsPreflightNeverOpensAuthorize(String path) {
        given()
                .urlEncodingEnabled(false)
                .header("Origin", ALLOWED_ORIGIN)
                .header("Access-Control-Request-Method", "GET")
                .when()
                .options(path)
                .then()
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue())
                .header("Access-Control-Allow-Methods", nullValue());
    }

    // A matrix parameter is stripped before routing, so /authorize;x=1 reaches the endpoint
    // itself: the request is routed (not a 404) and still gets no allow-origin.
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/authorize", "/authorize/", "/authorize;x=1", "/authorize;x=1/",
        "/authorize;x=%2Fy", "/authorize;x=a%2Fb", "/authorize;x=%2F..", "/authorize;%2F..",
        "/authorize;x=%2e%2e%2Fy", "/authorize;x=+%2Fy", "/authorize%2F;x=1"})
    @DisplayName("a listed-origin request to /authorize gets no allow-origin (RFC 9700 §2.6)")
    void corsRequestNeverOpensAuthorize(String path) {
        given()
                .urlEncodingEnabled(false)
                .header("Origin", ALLOWED_ORIGIN)
                .when()
                .get(path)
                .then()
                .statusCode(not(404))
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue());
    }

    // A form POST to /authorize is a top-level navigation, not a CORS request: listed or not, the
    // origin is not checked, the endpoint answers, and the answer opens nothing cross-origin.
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {ALLOWED_ORIGIN, "https://rp.example"})
    @DisplayName("a form POST to /authorize, from a listed origin or not, reaches the endpoint and gets no allow-origin")
    void corsPostNeverOpensAuthorize(String origin) {
        int status = given()
                .header("Origin", origin)
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .contentType("application/x-www-form-urlencoded")
                .formParam("response_type", "code")
                .when()
                .post("/authorize")
                .then()
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue())
                .extract()
                .statusCode();
        assertThat(status).isNotIn(403, 404, 405, 415);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/end_session", "/end_session/", "/end_session;x=1"})
    @DisplayName("a listed origin gets no allow-origin from /end_session, by preflight or request")
    void corsNeverOpensEndSession(String path) {
        given()
                .urlEncodingEnabled(false)
                .header("Origin", ALLOWED_ORIGIN)
                .header("Access-Control-Request-Method", "POST")
                .when()
                .options(path)
                .then()
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue());
        given()
                .urlEncodingEnabled(false)
                .header("Origin", ALLOWED_ORIGIN)
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .when()
                .get(path)
                .then()
                .statusCode(not(404))
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue());
    }

    /** Encodings of the endpoint name, crossed with a matrix parameter and a trailing slash. */
    static Stream<String> encodedAuthorizePaths() {
        List<String> names = List.of(
                "authorize", "%61uthorize", "authoriz%65", "AUTHORIZE",
                "%2Fauthorize", "authorize%2F", "x%2Fauthorize", "authorize%2Fx",
                "authorize%3Bx=1", "authorize%253Bx=1", "authoriz%2565", "%2561uthorize",
                "authorize%5C", "%5Cauthorize", "authorize%C0%AF", "%C0%AFauthorize",
                "authorize%20", "authorize%09", "%20authorize");
        List<String> paths = new ArrayList<>();
        for (String name : names) {
            for (String matrix : List.of("", ";x=1")) {
                for (String trailing : List.of("", "/")) {
                    paths.add("/" + name + matrix + trailing);
                }
            }
        }
        return paths.stream();
    }

    // Whatever the router does with an encoding, a path it routes (GET is not a 404) must get no
    // allow-origin, on the request and on the preflight. The CORS filter answers a preflight before
    // routing, so whether a path is routed is read from the GET.
    @ParameterizedTest(name = "{0}")
    @MethodSource("encodedAuthorizePaths")
    @DisplayName("any encoding of /authorize the router routes gets no allow-origin, GET or preflight")
    void routedEncodingsNeverOpenAuthorize(String path) {
        ExtractableResponse<Response> get = given()
                .urlEncodingEnabled(false)
                .header("Origin", ALLOWED_ORIGIN)
                .when()
                .get(path)
                .then()
                .extract();
        if (get.statusCode() == 404) {
            return;
        }
        ExtractableResponse<Response> preflight = given()
                .urlEncodingEnabled(false)
                .header("Origin", ALLOWED_ORIGIN)
                .header("Access-Control-Request-Method", "GET")
                .when()
                .options(path)
                .then()
                .extract();
        assertThat(get.header("Access-Control-Allow-Origin"))
                .as("GET %s routed (%d) and opened", path, get.statusCode())
                .isNull();
        assertThat(preflight.header("Access-Control-Allow-Origin"))
                .as("preflight %s opened", path)
                .isNull();
    }
}
