package dev.tessera.iam.launcher.edge;

import static org.assertj.core.api.Assertions.assertThat;

import io.vertx.core.http.impl.HttpUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The path matcher, fed the way the filter feeds it: the raw path goes through Vert.x's own
 * normalization first, as {@code RoutingContext.normalizedPath()} does.
 */
@DisplayName("AuthorizeCorsExclusion — which paths count as the authorization endpoint")
class AuthorizeCorsExclusionTest {

    private static boolean matches(String rawPath) {
        return AuthorizeCorsExclusion.isAuthorizeEndpoint(HttpUtils.normalizePath(rawPath));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
        "/authorize", "/authorize/", "//authorize", "/%61uthorize", "/x/../authorize", "/./authorize",
        "/authorize;x=1", "/authorize;x=1/", "/authorize;x=1;y=2", "/authorize/;x=1", "/authorize%3Bx=1",
        "/realms/r1/authorize", "/realms;v=1/r1/authorize;x=1",
        // An encoded '/' inside a matrix value stays inside its segment, as it does for the router.
        "/authorize;x=%2Fy", "/authorize;x=a%2Fb", "/authorize;x=%2F..", "/authorize;%2F..",
        "/authorize;x=%2e%2e%2Fy", "/authorize;x=+%2Fy",
        // With a ';' the router rebuilds the path from decoded names: authorize%2F becomes authorize/.
        "/authorize%2F;x=1", "/authorize%2F;x=1/", "/x%2Fauthorize;x=1"
    })
    @DisplayName("every shape that can route to /authorize matches")
    void authorizeShapesMatch(String rawPath) {
        assertThat(matches(rawPath)).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
        "/end_session", "/end_session/", "//end_session", "/end%5Fsession", "/end_session;x=1",
        "/end_session%2F;x=1", "/realms/r1/end_session"
    })
    @DisplayName("every shape that can route to /end_session matches too")
    void endSessionShapesMatch(String rawPath) {
        assertThat(matches(rawPath)).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/authorize", "/authorize/", "/authorize;x=1", "/realms/r1/authorize", "/%61uthorize"})
    @DisplayName("the form-post exemption covers the authorization endpoint's shapes")
    void formPostExemptionCoversAuthorize(String rawPath) {
        assertThat(AuthorizeCorsExclusion.routesToAuthorizationEndpoint(HttpUtils.normalizePath(rawPath))).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/end_session", "/end_session;x=1", "/token", "/revoke", "/signin", "/authorizex",
        "/authorize/x"})
    @DisplayName("the form-post exemption never covers /end_session or any other endpoint")
    void formPostExemptionIsAuthorizeOnly(String rawPath) {
        assertThat(AuthorizeCorsExclusion.routesToAuthorizationEndpoint(HttpUtils.normalizePath(rawPath))).isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8",
        "APPLICATION/X-WWW-FORM-URLENCODED", " application/x-www-form-urlencoded ;charset=utf-8"})
    @DisplayName("a form-encoded media type is recognised with or without parameters")
    void formEncoded(String contentType) {
        assertThat(AuthorizeCorsExclusion.isFormEncoded(contentType)).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"application/json", "text/plain", "multipart/form-data; boundary=x",
        "application/x-www-form-urlencodedx", ""})
    @DisplayName("any other media type is not exempted")
    void notFormEncoded(String contentType) {
        assertThat(AuthorizeCorsExclusion.isFormEncoded(contentType)).isFalse();
        assertThat(AuthorizeCorsExclusion.isFormEncoded(null)).isFalse();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {
        "/", "/token", "/introspect", "/revoke", "/q/health", "/authorizex", "/xauthorize", "/authorize/x",
        "/authorize;x=1/token", "/.well-known/openid-configuration", "/logout", "/end_sessionx", "/end_session/x",
        // Double encoding is decoded once by the router too, so these do not route to /authorize.
        "/authorize%253Bx=1", "/authoriz%2565"
    })
    @DisplayName("other endpoints do not match")
    void otherPathsDoNotMatch(String rawPath) {
        assertThat(matches(rawPath)).isFalse();
    }
}
