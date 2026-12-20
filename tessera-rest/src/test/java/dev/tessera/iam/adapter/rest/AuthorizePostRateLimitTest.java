// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;

import dev.tessera.iam.adapter.rest.support.FakeClientRepository;
import dev.tessera.iam.adapter.rest.support.RecordingRateLimitMetrics;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The rate limit of a form-encoded {@code POST /authorize} (OpenID Connect Core 1.0 §3.1.2.1), with
 * the limiter enabled and an allowance of three: the {@code client_id} is read from the form and
 * spends the per-client bucket a {@code GET} spends, the endpoint still receives every parameter, a
 * request without a {@code client_id} is held by the per-IP backstop alone, and the body is bounded
 * before it is read. Each test uses a fresh tenant, and a fresh source IP per request where only the
 * per-client bucket is under test, so no other bucket trips first.
 */
@QuarkusTest
@TestProfile(AuthorizePostRateLimitTest.Profile.class)
@DisplayName("POST /authorize — the form's client_id is rate limited as the GET's is")
class AuthorizePostRateLimitTest extends AuthorizationCodeFlowSupport {

    /** The limiter on, an allowance of three, a negligible refill, and the throttles recorded. */
    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "iam.ratelimit.enabled", "true",
                    "iam.ratelimit.authorize-capacity", "3",
                    "iam.ratelimit.authorize-refill-per-minute", "1");
        }

        @Override
        public Set<Class<?>> getEnabledAlternatives() {
            return Set.of(RecordingRateLimitMetrics.class);
        }
    }

    private static final AtomicInteger NEXT_IP = new AtomicInteger(1);

    @Inject
    RecordingRateLimitMetrics metrics;

    @TestHTTPResource("/authorize")
    URI authorizeEndpoint;

    /** A source address no other request in the run has used. */
    private static String freshIp() {
        int n = NEXT_IP.getAndIncrement();
        return "10." + (n >> 16 & 0xff) + "." + (n >> 8 & 0xff) + "." + (n & 0xff);
    }

    private static Response post(String tenant, String ip, Map<String, String> form) {
        return given().config(noFollow())
                .header("X-Tenant-Id", tenant)
                .header("X-Forwarded-For", ip)
                .contentType("application/x-www-form-urlencoded")
                .formParams(form)
                .when().post("/authorize");
    }

    private static Response post(String tenant, String ip, String clientId) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("response_type", "code");
        if (clientId != null) {
            form.put("client_id", clientId);
        }
        return post(tenant, ip, form);
    }

    private static Response get(String tenant, String ip, String clientId) {
        return given().config(noFollow())
                .header("X-Tenant-Id", tenant)
                .header("X-Forwarded-For", ip)
                .queryParam("response_type", "code")
                .queryParam("client_id", clientId)
                .when().get("/authorize");
    }

    private static void assertThrottled(Response response) {
        response.then().statusCode(429)
                .contentType("application/problem+json")
                .header("Retry-After", notNullValue())
                .header("Cache-Control", "no-store");
    }

    @Test
    @DisplayName("the form's client_id spends its own bucket: the 4th POST is 429, tagged AUTHORIZE, another client is fresh")
    void postSpendsThePerClientBucket() {
        String tenant = UUID.randomUUID().toString();
        for (int i = 0; i < 3; i++) {
            post(tenant, freshIp(), "form-client").then().statusCode(not(429));
        }
        assertThrottled(post(tenant, freshIp(), "form-client"));
        assertThat(metrics.surfacesThrottled(UUID.fromString(tenant))).containsExactly("AUTHORIZE");

        post(tenant, freshIp(), "another-client").then().statusCode(not(429));
    }

    @Test
    @DisplayName("GET and POST for one client share the bucket, and both are refused once it is spent")
    void getAndPostShareTheBucket() {
        String tenant = UUID.randomUUID().toString();
        get(tenant, freshIp(), "shared-client").then().statusCode(not(429));
        post(tenant, freshIp(), "shared-client").then().statusCode(not(429));
        get(tenant, freshIp(), "shared-client").then().statusCode(not(429));

        assertThrottled(post(tenant, freshIp(), "shared-client"));
        assertThrottled(get(tenant, freshIp(), "shared-client"));
        assertThat(metrics.surfacesThrottled(UUID.fromString(tenant))).containsExactly("AUTHORIZE", "AUTHORIZE");
    }

    @Test
    @DisplayName("a POST with no or a blank client_id is held by the per-IP bucket alone, tagged AUTHORIZE_IP")
    void missingClientIdFallsBackToThePerIpBucket() {
        String tenant = UUID.randomUUID().toString();
        String ip = freshIp();
        post(tenant, ip, (String) null).then().statusCode(not(429));
        post(tenant, ip, " ").then().statusCode(not(429));
        post(tenant, ip, "").then().statusCode(not(429));
        assertThrottled(post(tenant, ip, (String) null));
        assertThat(metrics.surfacesThrottled(UUID.fromString(tenant))).containsExactly("AUTHORIZE_IP");

        // No bucket is shared by the requests that named no client: another address is fresh.
        for (int i = 0; i < 3; i++) {
            post(tenant, freshIp(), (String) null).then().statusCode(not(429));
        }
    }

    @Test
    @DisplayName("a POST is keyed on its form's client_id, never on a client_id in its query string")
    void queryClientIdOfAPostIsNotTheKey() {
        String tenant = UUID.randomUUID().toString();
        for (int i = 0; i < 3; i++) {
            get(tenant, freshIp(), "drained-client").then().statusCode(not(429));
        }
        assertThrottled(get(tenant, freshIp(), "drained-client"));

        given().config(noFollow())
                .header("X-Tenant-Id", tenant)
                .header("X-Forwarded-For", freshIp())
                .contentType("application/x-www-form-urlencoded")
                .queryParam("client_id", "drained-client")
                .formParam("response_type", "code")
                .formParam("client_id", "fresh-client")
                .when().post("/authorize")
                .then().statusCode(not(429));
    }

    @Test
    @DisplayName("the endpoint still receives every parameter: a code is issued with state and iss, and redeems")
    void everyParameterReachesTheEndpoint() {
        String verifier = newVerifier();
        Map<String, String> form = new LinkedHashMap<>();
        form.put("response_type", "code");
        form.put("client_id", FakeClientRepository.PUBLIC_CLIENT_ID);
        form.put("redirect_uri", REDIRECT_URI);
        form.put("scope", "openid profile");
        form.put("state", "state-limited");
        form.put("nonce", "nonce-limited");
        form.put("code_challenge", s256(verifier));
        form.put("code_challenge_method", "S256");
        Response authorized = given().config(noFollow())
                .header("X-Tenant-Id", TENANT)
                .header("X-Forwarded-For", freshIp())
                .header("X-Subject-Id", "user-sub-limited")
                .contentType("application/x-www-form-urlencoded")
                .formParams(form)
                .when().post("/authorize");

        authorized.then().statusCode(302);
        assertThat(authorized.getHeader("Location")).startsWith(REDIRECT_URI + "?");
        Map<String, String> query = queryOf(authorized.getHeader("Location"));
        assertThat(query).containsEntry("state", "state-limited").containsEntry("iss", ISSUER).containsKey("code");
        tokenWithDpop(FakeClientRepository.PUBLIC_CLIENT_ID, query.get("code"), REDIRECT_URI, verifier,
                dpop.proof(TOKEN_ENDPOINT))
                .then().statusCode(200)
                .body("scope", equalTo("openid profile"));
    }

    /**
     * A form of exactly {@code length} bytes as sent: five parameters, each value under the
     * per-attribute limit the form reader applies of its own.
     */
    private static Map<String, String> formOfLength(int length) {
        int values = length - "x1=&x2=&x3=&x4=&x5=".length();
        Map<String, String> form = new LinkedHashMap<>();
        for (int i = 1; i <= 4; i++) {
            form.put("x" + i, "a".repeat(1700));
        }
        form.put("x5", "a".repeat(values - 4 * 1700));
        return form;
    }

    @Test
    @DisplayName("a body declared above the cap is refused with 413 before it is read; one at the cap is read")
    void oversizedBodyIsRefused() {
        String tenant = UUID.randomUUID().toString();
        Response read = post(tenant, freshIp(), formOfLength(8192));
        assertThat(read.statusCode()).isNotIn(411, 413, 429);

        post(tenant, freshIp(), formOfLength(8193))
                .then().statusCode(413)
                .contentType("application/problem+json")
                .header("Cache-Control", "no-store")
                .body("detail", equalTo("The request body is larger than 8192 bytes."));
    }

    @Test
    @DisplayName("a body that declares no length (chunked) is refused with 411, never read")
    void undeclaredLengthIsRefused() throws Exception {
        String tenant = UUID.randomUUID().toString();
        byte[] body = "response_type=code&client_id=chunked-client".getBytes(StandardCharsets.US_ASCII);
        HttpRequest chunked = HttpRequest.newBuilder(authorizeEndpoint)
                .header("X-Tenant-Id", tenant)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body)))
                .build();
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        HttpResponse<String> response = client.send(chunked, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(411);
        assertThat(response.headers().firstValue("Content-Type")).hasValueSatisfying(
                type -> assertThat(type).startsWith("application/problem+json"));
    }
}
