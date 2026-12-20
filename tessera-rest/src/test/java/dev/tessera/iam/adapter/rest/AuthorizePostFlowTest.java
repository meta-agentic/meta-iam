// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.nullValue;

import dev.tessera.iam.adapter.rest.session.SessionCookies;
import dev.tessera.iam.adapter.rest.signin.SignInCookies;
import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.FakeConsentStore;
import dev.tessera.iam.adapter.rest.support.FakePasswordCredentialVerifier;
import dev.tessera.iam.adapter.rest.support.FakeTenantRegistry;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.tenancy.TenantId;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * {@code POST /authorize} with a form-encoded body (OpenID Connect Core 1.0 §3.1.2.1): the same
 * request as a {@code GET} with a query string, answered the same way, through every branch the
 * endpoint has: a code for a signed-in user who consented, the hand-off to the hosted sign-in page
 * and its consent step, the scope checks, and the refusals that are never redirected.
 */
@QuarkusTest
@DisplayName("POST /authorize — a form-encoded request is answered exactly as the GET one is")
class AuthorizePostFlowTest extends AuthorizationCodeFlowSupport {

    private static final Pattern CSRF = Pattern.compile("name=\"csrf\" value=\"([^\"]+)\"");

    @Inject
    FakeTenantRegistry registry;

    @Inject
    FakeConsentStore consents;

    @AfterEach
    void restore() {
        registry.restore(TenantId.fromString(TENANT));
    }

    /** The authorization request's parameters, as both methods carry them. */
    private static Map<String, String> params(String clientId, String redirectUri, String scope, String state,
            String challenge) {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("response_type", "code");
        params.put("client_id", clientId);
        params.put("redirect_uri", redirectUri);
        params.put("scope", scope);
        params.put("state", state);
        if (challenge != null) {
            params.put("code_challenge", challenge);
            params.put("code_challenge_method", "S256");
        }
        return params;
    }

    private Response post(Map<String, String> params, String subject) {
        var req = given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .contentType("application/x-www-form-urlencoded")
                .formParams(params);
        if (subject != null) {
            req.header("X-Subject-Id", subject);
        }
        return req.when().post("/authorize");
    }

    private Response get(Map<String, String> params, String subject) {
        var req = given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .queryParams(params);
        if (subject != null) {
            req.header("X-Subject-Id", subject);
        }
        return req.when().get("/authorize");
    }

    private Response page(String transactionId, String binding) {
        return given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .cookie(SignInCookies.NAME, binding)
                .queryParam("txn", transactionId)
                .when().get("/signin");
    }

    private static String csrfOf(Response page) {
        Matcher m = CSRF.matcher(page.asString());
        assertThat(m.find()).as("the page carries a synchronizer token").isTrue();
        return m.group(1);
    }

    @Test
    @DisplayName("signed in: a code with state and iss, redeemed at /token like a GET's")
    void signedInGetsACodeThatRedeems() {
        String verifier = newVerifier();

        Response authorized = post(params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid profile",
                "state-post", s256(verifier)), "user-sub-post");

        authorized.then().statusCode(302);
        assertThat(authorized.getHeader("Location")).startsWith(REDIRECT_URI + "?");
        Map<String, String> query = queryOf(authorized.getHeader("Location"));
        assertThat(query).containsEntry("state", "state-post").containsEntry("iss", ISSUER).containsKey("code");
        tokenWithDpop(FakeClientRepository.PUBLIC_CLIENT_ID, query.get("code"), REDIRECT_URI, verifier,
                dpop.proof(TOKEN_ENDPOINT))
                .then().statusCode(200)
                .body("scope", equalTo("openid profile"));
    }

    @Test
    @DisplayName("signed out: parked for the hosted page, signed in there, and answered with a code")
    void signedOutContinuesThroughSignIn() {
        String verifier = newVerifier();
        Response parked = post(params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid",
                "state-signin", s256(verifier)), null);

        parked.then().statusCode(303).header("Cache-Control", "no-store");
        URI location = URI.create(parked.getHeader("Location"));
        assertThat(location.getPath()).isEqualTo("/signin");
        String txn = queryOf(location.toString()).get("txn");
        String binding = parked.getCookie(SignInCookies.NAME);
        assertThat(parked.getHeader("Set-Cookie")).containsIgnoringCase("SameSite=Lax");

        Response signedIn = given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .header("Sec-Fetch-Site", "same-origin")
                .cookie(SignInCookies.NAME, binding)
                .contentType("application/x-www-form-urlencoded")
                .formParam("txn", txn)
                .formParam("csrf", csrfOf(page(txn, binding)))
                .formParam("username", FakePasswordCredentialVerifier.USERNAME)
                .formParam("password", FakePasswordCredentialVerifier.CORRECT_PASSWORD)
                .when().post("/signin");

        signedIn.then().statusCode(303);
        Map<String, String> query = queryOf(signedIn.getHeader("Location"));
        assertThat(query).containsEntry("state", "state-signin").containsEntry("iss", ISSUER).containsKey("code");
        assertThat(signedIn.getCookie(SessionCookies.NAME)).isNotBlank();
        tokenWithDpop(FakeClientRepository.PUBLIC_CLIENT_ID, query.get("code"), REDIRECT_URI, verifier,
                dpop.proof(TOKEN_ENDPOINT))
                .then().statusCode(200);
    }

    @Test
    @DisplayName("signed in without consent: sent to the consent step, whose allow answers with a code")
    void signedInWithoutConsentIsAsked() {
        String subject = UUID.randomUUID().toString();
        consents.requireConsent(subject);
        Response parked = post(params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid",
                "state-consent", s256(newVerifier())), subject);

        parked.then().statusCode(303);
        String txn = queryOf(parked.getHeader("Location")).get("txn");
        String binding = parked.getCookie(SignInCookies.NAME);
        Response asked = page(txn, binding);
        asked.then().statusCode(200).body(org.hamcrest.Matchers.containsString("action=\"signin/consent\""));

        Response allowed = given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .header("Sec-Fetch-Site", "same-origin")
                .cookie(SignInCookies.NAME, binding)
                .contentType("application/x-www-form-urlencoded")
                .formParam("txn", txn)
                .formParam("csrf", csrfOf(asked))
                .formParam("decision", "allow")
                .when().post("/signin/consent");

        allowed.then().statusCode(303);
        assertThat(queryOf(allowed.getHeader("Location")))
                .containsEntry("state", "state-consent").containsEntry("iss", ISSUER).containsKey("code");
    }

    @Test
    @DisplayName("an unregistered scope and one outside the realm's catalogue are redirected as invalid_scope")
    void scopeChecksApply() {
        Response unregistered = post(params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI,
                "openid admin.all", "state-unregistered", s256(newVerifier())), "user-sub-post");
        unregistered.then().statusCode(302);
        assertThat(queryOf(unregistered.getHeader("Location")))
                .containsEntry("error", "invalid_scope").containsEntry("state", "state-unregistered")
                .containsEntry("iss", ISSUER).doesNotContainKey("code");

        registry.declareScopes(TenantId.fromString(TENANT), ScopeCatalogue.declared(List.of("openid", "email")));
        for (String subject : new String[] {"user-sub-post", null}) {
            Response outside = post(params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid profile",
                    "state-outside", s256(newVerifier())), subject);
            outside.then().statusCode(302);
            assertThat(queryOf(outside.getHeader("Location")))
                    .containsEntry("error", "invalid_scope").containsEntry("state", "state-outside")
                    .doesNotContainKey("code");
        }
    }

    @Test
    @DisplayName("each refusal is the GET one: never redirected to an unregistered URI, PKCE still required")
    void refusalsMatchTheGetOnes() {
        List<Map<String, String>> refused = List.of(
                params("no-such-client", REDIRECT_URI, "openid", "s", s256(newVerifier())),
                params(FakeClientRepository.PUBLIC_CLIENT_ID, "https://evil.example/cb", "openid", "s",
                        s256(newVerifier())),
                params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid", "s", null));
        for (Map<String, String> request : refused) {
            Response byGet = get(request, "user-sub-post");
            Response byPost = post(request, "user-sub-post");
            byPost.then().statusCode(400).header("Location", nullValue());
            assertThat(byPost.statusCode()).isEqualTo(byGet.statusCode());
            assertThat(byPost.jsonPath().getString("error")).isEqualTo(byGet.jsonPath().getString("error"));
        }
    }

    @Test
    @DisplayName("a POST reads its parameters from the body only: the same parameters in the query string are not read")
    void queryStringOfAPostIsNotRead() {
        Map<String, String> request = params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid",
                "state-query", s256(newVerifier()));
        given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .header("X-Subject-Id", "user-sub-post")
                .contentType("application/x-www-form-urlencoded")
                .queryParams(request)
                .formParam("unused", "x")
                .when().post("/authorize")
                .then().statusCode(400)
                .body("error", equalTo("invalid_request"))
                .header("Location", nullValue());
    }

    @Test
    @DisplayName("a body that is not form-encoded is refused (415), never parsed")
    void onlyFormEncodedBodies() {
        given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .header("X-Subject-Id", "user-sub-post")
                .contentType("application/json")
                .body("{\"response_type\":\"code\",\"client_id\":\"" + FakeClientRepository.PUBLIC_CLIENT_ID + "\"}")
                .when().post("/authorize")
                .then().statusCode(415)
                .header("Location", nullValue());
    }

    @Test
    @DisplayName("the body is bounded with the limiter off too: one declared above the cap is refused with 413")
    void oversizedBodyIsRefusedWithTheLimiterOff() {
        Map<String, String> request = params(FakeClientRepository.PUBLIC_CLIENT_ID, REDIRECT_URI, "openid",
                "state", s256(newVerifier()));
        for (int i = 1; i <= 5; i++) {
            request.put("x" + i, "a".repeat(1700));
        }
        post(request, "user-sub-post")
                .then().statusCode(413)
                .contentType("application/problem+json")
                .body("detail", equalTo("The request body is larger than 8192 bytes."))
                .header("Location", nullValue());
    }
}
