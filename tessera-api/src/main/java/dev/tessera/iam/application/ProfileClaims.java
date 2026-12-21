package dev.tessera.iam.application;

import dev.tessera.iam.application.port.out.UserProfilePort;
import dev.tessera.iam.domain.authcode.IssuedTokenClaims;
import dev.tessera.iam.domain.authflow.UserProfile;
import dev.tessera.iam.domain.tenancy.RealmKey;
import dev.tessera.iam.domain.tenancy.ScopeCatalogue;
import dev.tessera.iam.domain.token.ClaimSet;
import io.smallrye.mutiny.Uni;
import java.time.Instant;
import java.util.Set;

/**
 * Assembles an ID token's claims for a person, the same way on every path that issues one (the
 * code grant and the refresh grant): the registered claims, then the profile claims the granted
 * scopes release, of those still offered in the realm, then the realm claims last. The user record is read only when the {@code email}
 * or {@code profile} scope was granted.
 *
 * <p>The UserInfo response is assembled here too, with the same filter ({@link #released}): a
 * granted scope releases its claims only while the realm still offers it, at the time of the call.
 */
final class ProfileClaims {

    private ProfileClaims() {
    }

    /**
     * @param scopes  the scopes granted
     * @param offered the scopes offered in the realm now (ADR-IAM-010): a granted scope no longer
     *                offered, because a level narrowed after the grant, releases no claim
     */
    static Uni<ClaimSet> idToken(
            UserProfilePort profiles, String issuer, String subjectId, String clientId, String nonce,
            Instant issuedAt, Instant expiresAt, RealmKey realm, Set<String> scopes, ScopeCatalogue offered) {
        ClaimSet base = IssuedTokenClaims.idToken(issuer, subjectId, clientId, nonce, issuedAt, expiresAt);
        return withReleasedProfile(profiles, base, realm, subjectId, released(scopes, offered))
                .map(claims -> IssuedTokenClaims.withRealm(claims, realm));
    }

    /**
     * The UserInfo response (OpenID Connect Core 1.0 §5.3.2): {@code sub}, then the profile claims
     * the granted scopes release, of those still offered in the realm, with no realm claims.
     *
     * @param scopes  the scopes granted, already narrowed to the client's registration
     * @param offered the scopes offered in the realm now
     */
    static Uni<ClaimSet> userInfo(
            UserProfilePort profiles, RealmKey realm, String subjectId, Set<String> scopes, ScopeCatalogue offered) {
        ClaimSet base = new ClaimSet(java.util.Map.of("sub", subjectId));
        return withReleasedProfile(profiles, base, realm, subjectId, released(scopes, offered));
    }

    /**
     * The filter both the ID token and the UserInfo response apply: of the scopes granted, those the
     * realm offers now (ADR-IAM-010, "A realm's scope catalogue").
     */
    static Set<String> released(Set<String> scopes, ScopeCatalogue offered) {
        return scopes.stream().filter(offered::permits)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    private static Uni<ClaimSet> withReleasedProfile(
            UserProfilePort profiles, ClaimSet base, RealmKey realm, String subjectId, Set<String> released) {
        Uni<UserProfile> profile = released.contains("email") || released.contains("profile")
                ? profiles.find(realm, subjectId)
                : Uni.createFrom().item(UserProfile.EMPTY);
        return profile.map(found -> IssuedTokenClaims.withProfile(
                base, found == null ? UserProfile.EMPTY : found, released));
    }
}
