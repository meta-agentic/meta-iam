// SPDX-License-Identifier: Apache-2.0
package dev.tessera.iam.adapter.rest.token;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import dev.tessera.iam.adapter.rest.config.ClientAssertionConfig;
import io.vertx.mutiny.core.Vertx;
import jakarta.enterprise.inject.Alternative;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;

/**
 * {@link TrustedIssuerJwks} as configured, with the key-set fetch answered from memory: every
 * configured key-set URL serves the public half of {@link #PLATFORM_KEY}, and the address check is
 * given a public documentation address (203.0.113.7). Everything after the fetch is production code:
 * which issuers are trusted, their policy, and the verification of the token. The fetch itself, over
 * real TLS, is covered in the REST module by the keyless client authentication flow test.
 *
 * <p>Enabled by a test profile, never by default. It lives in this package because the transport is
 * a package-private seam of {@link TrustedIssuerJwks}.
 */
@Alternative
@Singleton
public class InMemoryIssuerJwks extends TrustedIssuerJwks {

    /** The key a workload's platform signs its tokens with; generated for this run. */
    public static final RSAKey PLATFORM_KEY = generate();

    @Inject
    public InMemoryIssuerJwks(Vertx vertx, Clock clock, ClientAssertionConfig config) {
        super(vertx, clock::instant, config,
                uri -> new Transport.Response(200,
                        new JWKSet(PLATFORM_KEY.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8)),
                host -> new InetAddress[] {InetAddress.getByName("203.0.113.7")});
    }

    /** A token as the platform issues it to its workload, signed with {@link #PLATFORM_KEY}. */
    public static String sign(JWTClaimsSet claims) {
        try {
            SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .type(JOSEObjectType.JWT).keyID(PLATFORM_KEY.getKeyID()).build(), claims);
            token.sign(new RSASSASigner(PLATFORM_KEY));
            return token.serialize();
        } catch (Exception e) {
            throw new IllegalStateException("cannot sign the platform token", e);
        }
    }

    private static RSAKey generate() {
        try {
            return new RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE).keyID("platform-key").generate();
        } catch (Exception e) {
            throw new IllegalStateException("cannot generate the platform key", e);
        }
    }
}
