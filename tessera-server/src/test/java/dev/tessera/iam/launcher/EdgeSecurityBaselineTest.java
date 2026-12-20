package dev.tessera.iam.launcher;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * End-to-end edge security baseline (RFC 9700 §2): every response carries the strict
 * security-header set, and CORS denies by default. Asserted against the health probe — an
 * always-on, tenant-unscoped route — so the checks are independent of any one protocol
 * endpoint's own {@code X-Tenant-Id} requirement. HSTS is verified absent here because it is
 * emitted only when served over TLS (production profile). The hosted sign-in page is the one
 * path whose Content-Security-Policy is its own.
 */
@QuarkusTest
@DisplayName("Edge security baseline — headers + CORS deny-by-default")
class EdgeSecurityBaselineTest {

    private static final String ENDPOINT = "/q/health";

    @Test
    @DisplayName("every response carries the strict security-header baseline")
    void securityHeadersPresent() {
        given()
                .when()
                .get(ENDPOINT)
                .then()
                .statusCode(200)
                .header("X-Content-Type-Options", equalTo("nosniff"))
                .header("X-Frame-Options", equalTo("DENY"))
                .header("Referrer-Policy", equalTo("no-referrer"))
                .header("Content-Security-Policy", containsString("default-src 'none'"))
                .header("Content-Security-Policy", containsString("form-action 'none'"));
    }

    @Test
    @DisplayName("the hosted sign-in page carries its own policy only, never the server-wide one as well")
    void signInPageHasItsOwnPolicyOnly() {
        // Browsers enforce every policy a response carries, so a second, server-wide
        // form-action 'none' would block the page's form.
        var response = given()
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .when()
                .get("/signin");
        assertThat(response.getHeaders().getValues("Content-Security-Policy"))
                .singleElement()
                .asString()
                .contains("style-src 'self'")
                .doesNotContain("script-src");
        response.then()
                .header("X-Frame-Options", equalTo("DENY"))
                .header("X-Content-Type-Options", equalTo("nosniff"));
    }

    @Test
    @DisplayName("the sign-in form's own same-origin post passes CORS (deny-by-default stays for others)")
    void sameOriginSignInPostPassesCors() {
        // A browser sends Origin on a same-origin form post; the deny-by-default CORS policy must
        // not turn the page's own form away. With no binding cookie the page answers 400.
        String self = "http://localhost:" + io.restassured.RestAssured.port;
        given()
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .header("Origin", self)
                .header("Sec-Fetch-Site", "same-origin")
                .contentType("application/x-www-form-urlencoded")
                .formParam("txn", "t")
                .formParam("csrf", "c")
                .when()
                .post("/signin")
                .then()
                .statusCode(400);
        given()
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .header("Origin", "https://evil.example")
                .contentType("application/x-www-form-urlencoded")
                .formParam("txn", "t")
                .when()
                .post("/signin")
                .then()
                .statusCode(403);
    }

    @Test
    @DisplayName("the path of a sign-in theme's files keeps the server-wide policy and headers")
    void themeAssetsKeepServerPolicy() {
        given()
                .when()
                .get("/assets/themes/any/theme.css")
                .then()
                .header("Content-Security-Policy", containsString("form-action 'none'"))
                .header("X-Content-Type-Options", equalTo("nosniff"));
    }

    @Test
    @DisplayName("the sign-in page keeps a real Origin on its own post, and only that page does")
    void signInPageReferrerPolicy() {
        // Under no-referrer a browser posts the form with Origin: null, and CORS refuses it.
        var page = given()
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .when()
                .get("/signin");
        assertThat(page.getHeaders().getValues("Referrer-Policy")).containsExactly("same-origin");
        given().when().get("/signin-elsewhere").then().header("Referrer-Policy", equalTo("no-referrer"));
        given().when().get("/q/health").then().header("Referrer-Policy", equalTo("no-referrer"));
    }

    @Test
    @DisplayName("a path that merely starts with /signin keeps the server-wide policy")
    void signInPrefixKeepsServerPolicy() {
        given()
                .when()
                .get("/signin-elsewhere")
                .then()
                .header("Content-Security-Policy", containsString("form-action 'none'"));
    }

    @Test
    @DisplayName("HSTS is not emitted over plain HTTP (enabled only in prod)")
    void noHstsOutsideProd() {
        given()
                .when()
                .get(ENDPOINT)
                .then()
                .statusCode(200)
                .header("Strict-Transport-Security", nullValue());
    }

    @Test
    @DisplayName("CORS denies an unlisted origin (deny-by-default → 403)")
    void corsDeniesUnlistedOrigin() {
        given()
                .header("Origin", "https://evil.example")
                .when()
                .get(ENDPOINT)
                .then()
                .statusCode(403);
    }

    @Test
    @DisplayName("POST /authorize is routed and keeps the framing and content policy of every response")
    void postAuthorizeKeepsTheFramingHeaders() {
        int status = given()
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .contentType("application/x-www-form-urlencoded")
                .formParam("response_type", "code")
                .formParam("client_id", "any")
                .when()
                .post("/authorize")
                .then()
                .header("X-Frame-Options", equalTo("DENY"))
                .header("Content-Security-Policy", containsString("frame-ancestors 'none'"))
                .header("Content-Security-Policy", containsString("form-action 'none'"))
                .extract()
                .statusCode();
        // Mapped for POST with a form body: neither unrouted, nor a method or media type it refuses.
        assertThat(status).isNotIn(404, 405, 415);
    }

    @Test
    @DisplayName("a form POST to /authorize from an unlisted origin is a navigation: not CORS-refused, no allow-origin")
    void formPostToAuthorizeFromAnUnlistedOriginIsNotCorsRefused() {
        // OIDC Core 3.1.2.1 lets a relying party on its own domain post the authorization request;
        // the browser sends its Origin on that top-level navigation. The deny-by-default 403 is
        // not applied to it; the endpoint answers (here: no datasource, so not a code) and the
        // response still opens nothing cross-origin.
        var response = given()
                .header("Origin", "https://rp.example")
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .contentType("application/x-www-form-urlencoded")
                .formParam("response_type", "code")
                .when()
                .post("/authorize");
        assertThat(response.statusCode()).isNotIn(403, 404, 405, 415);
        assertThat(response.asString()).doesNotContain("CORS Rejected");
        response.then()
                .header("Access-Control-Allow-Origin", nullValue())
                .header("Access-Control-Allow-Credentials", nullValue())
                .header("X-Frame-Options", equalTo("DENY"));
    }

    @Test
    @DisplayName("a preflight to /authorize from an unlisted origin is still refused")
    void preflightToAuthorizeFromAnUnlistedOriginIsRefused() {
        given()
                .header("Origin", "https://rp.example")
                .header("Access-Control-Request-Method", "POST")
                .when()
                .options("/authorize")
                .then()
                .statusCode(403)
                .header("Access-Control-Allow-Origin", nullValue());
    }

    @Test
    @DisplayName("a non-form POST to /authorize from an unlisted origin is still refused")
    void nonFormPostToAuthorizeFromAnUnlistedOriginIsRefused() {
        given()
                .header("Origin", "https://rp.example")
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .contentType("application/json")
                .body("{\"response_type\":\"code\"}")
                .when()
                .post("/authorize")
                .then()
                .statusCode(403)
                .header("Access-Control-Allow-Origin", nullValue());
    }

    @Test
    @DisplayName("a form POST to another endpoint from an unlisted origin is still refused")
    void formPostElsewhereFromAnUnlistedOriginIsRefused() {
        given()
                .header("Origin", "https://rp.example")
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .when()
                .post("/token")
                .then()
                .statusCode(403)
                .header("Access-Control-Allow-Origin", nullValue());
        given()
                .header("Origin", "https://rp.example")
                .header("X-Tenant-Id", java.util.UUID.randomUUID().toString())
                .contentType("application/x-www-form-urlencoded")
                .formParam("client_id", "c")
                .when()
                .post("/end_session")
                .then()
                .statusCode(403)
                .header("Access-Control-Allow-Origin", nullValue());
    }

    @Test
    @DisplayName("CORS rejects an unlisted-origin preflight and echoes no allow-origin")
    void corsPreflightRejectsUnlistedOrigin() {
        given()
                .header("Origin", "https://evil.example")
                .header("Access-Control-Request-Method", "GET")
                .when()
                .options(ENDPOINT)
                .then()
                .statusCode(403)
                .header("Access-Control-Allow-Origin", nullValue());
    }
}
