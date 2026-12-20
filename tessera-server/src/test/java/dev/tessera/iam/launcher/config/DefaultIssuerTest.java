package dev.tessera.iam.launcher.config;

import static org.assertj.core.api.Assertions.assertThat;

import dev.tessera.iam.adapter.persistence.signingkey.SigningKeyConfig;
import dev.tessera.iam.adapter.rest.config.OidcDiscoveryConfig;
import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfig;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.io.IOException;
import java.net.URL;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The default issuer names the default listener: with {@code TESSERA_OIDC_ISSUER} unset, the issuer
 * discovery advertises and tokens carry is {@code http://localhost:} followed by the port the server
 * listens on, so a default boot is not advertising an origin nothing answers on.
 *
 * <p>The shipped {@code application.properties} is read on its own, with property expressions expanded
 * as at runtime but with no profile, no environment and no system properties, which is what a boot
 * with nothing set sees; the {@code %test} issuer is therefore not in play.
 */
@DisplayName("Default issuer — names the port the server listens on")
class DefaultIssuerTest {

    private static SmallRyeConfig shipped(Map<String, String> overrides) throws IOException {
        URL properties = DefaultIssuerTest.class.getClassLoader().getResource("application.properties");
        assertThat(properties).as("the shipped application.properties is on the classpath").isNotNull();
        return new SmallRyeConfigBuilder()
                .addDefaultInterceptors()
                .withSources(new PropertiesConfigSource(properties, 250))
                .withSources(new PropertiesConfigSource(overrides, "overrides", 400))
                .withMapping(OidcDiscoveryConfig.class)
                .withMapping(SigningKeyConfig.class)
                .withValidateUnknown(false)
                .build();
    }

    @Test
    @DisplayName("with nothing set, the issuer is http://localhost on the default listen port")
    void defaultIssuerMatchesDefaultPort() throws IOException {
        SmallRyeConfig config = shipped(Map.of());

        String port = config.getValue("quarkus.http.port", String.class);
        assertThat(config.getValue("iam.oidc.issuer", String.class)).isEqualTo("http://localhost:" + port);
        assertThat(config.getConfigMapping(OidcDiscoveryConfig.class).issuer())
                .isEqualTo("http://localhost:" + port);
        // The signing keys derive the same value, so IssuerConsistencyCheck passes a default boot.
        assertThat(config.getConfigMapping(SigningKeyConfig.class).issuer())
                .isEqualTo("http://localhost:" + port);
    }

    @Test
    @DisplayName("a changed listen port moves the default issuer with it")
    void defaultIssuerFollowsThePort() throws IOException {
        SmallRyeConfig config = shipped(Map.of("quarkus.http.port", "9123"));

        assertThat(config.getConfigMapping(OidcDiscoveryConfig.class).issuer()).isEqualTo("http://localhost:9123");
    }

    @Test
    @DisplayName("a configured issuer is used verbatim, whatever the port")
    void configuredIssuerWins() throws IOException {
        SmallRyeConfig config = shipped(Map.of("TESSERA_OIDC_ISSUER", "https://iam.example.com"));

        assertThat(config.getConfigMapping(OidcDiscoveryConfig.class).issuer()).isEqualTo("https://iam.example.com");
        assertThat(config.getConfigMapping(SigningKeyConfig.class).issuer()).isEqualTo("https://iam.example.com");
    }

    @Test
    @DisplayName("the mapping's own default, with no properties file at all, also names the listen port")
    void mappingDefaultMatchesThePort() {
        SmallRyeConfig config = new SmallRyeConfigBuilder()
                .addDefaultInterceptors()
                .withSources(new PropertiesConfigSource(Map.of("quarkus.http.port", "8090"), "port", 400))
                .withMapping(OidcDiscoveryConfig.class)
                .withValidateUnknown(false)
                .build();

        assertThat(config.getConfigMapping(OidcDiscoveryConfig.class).issuer()).isEqualTo("http://localhost:8090");
    }
}
