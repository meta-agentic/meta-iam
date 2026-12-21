# The UserInfo endpoint

## The problem

A relying party that wants the signed-in person's claims, beyond what the ID token carries, calls the UserInfo endpoint with an access token. That makes the endpoint a resource like any other. It should accept only tokens meant for it, check their binding, and stop answering once the operator revokes the client. Otherwise a token minted for some API becomes a key to the user's profile.

## The standards

- **OpenID Connect Core 1.0 §5.3**: the endpoint, its request (§5.3.1) and response (§5.3.2), and its errors (§5.3.3).
- **RFC 6750**: bearer token usage. The header form (§2.1) and the form body (§2.2) are allowed. The query string (§2.3) is not used here.
- **RFC 9449 §7.1**: a DPoP-bound token is presented with `Authorization: DPoP` and a proof carrying `ath`, the hash of the access token.
- **RFC 8707 / RFC 9068**: the endpoint has an audience, like any resource.

## How tessera applies it (Built)

`GET` and `POST /userinfo`, served by `UserInfoResource` and `UserInfoService` (`tessera-api/src/main/java/dev/tessera/iam/application/UserInfoService.java`). Discovery publishes `userinfo_endpoint`. The decision is [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D3 consequence 5, recorded in its status log on 2026-12-21.

**Its own audience.** The endpoint is the resource `<issuer>/userinfo`. A client that calls it registers that exact value in its `user_audiences` and obtains a token naming it, as for any other API (see [Audiences](audiences-and-resource-indicators.md)). A token naming any other resource is `invalid_token` here. Because a token for a person names one resource, a client that calls both an API and `/userinfo` refreshes once for each.

**Where the token is read.** From `Authorization: Bearer`, from `Authorization: DPoP` with a `DPoP` proof header, or from the `access_token` form parameter of a form-encoded `POST`. A token in the query string is refused with `invalid_request`, and so is a token presented in more than one place. A DPoP-bound token sent as a bearer token, including in the form body, is refused.

**The checks, in order:**

1. The token verifies under a key published for the request's realm, names that realm, carries this issuer, and has not expired. These are the same checks as introspection.
2. Its `aud` names this endpoint.
3. It comes with the proof its binding needs:
   - a DPoP-bound token (`cnf.jkt`) with a proof for this method and URL, carrying the token's hash in `ath` and signed by the bound key;
   - a certificate-bound token (`cnf["x5t#S256"]`) over a connection whose certificate the edge asserts and that matches it;
   - an unbound token as a bearer token.
4. The tenant is registered and active. The client still exists, and the token was not issued before the client's `grants_valid_after`.

Every failure is `401 invalid_token`, except a bad proof, which is `401 invalid_dpop_proof`. A valid token that was not issued for a person with `openid`, such as a `client_credentials` token, is `403 insufficient_scope`. A request with no token is `401` with a challenge that carries no error code. Every answer is `Cache-Control: no-store`.

**Revocation.** `/revoke` does nothing to an access token. So before its expiry, a token stops working here only in three cases: the operator raises the client's `grants_valid_after`, the client is removed, or the tenant is suspended. Unlike introspection, this endpoint applies `grants_valid_after` to access tokens.

**What it releases.** `sub`, plus the claims of the granted scopes, filtered **at the time of the call** to the scopes still registered for the client and still offered in the realm. The filter is the same one the ID token uses (`ProfileClaims.released`). A scope narrowed away after the token was issued releases nothing. No realm claims are returned. See [Scopes](scopes.md).

**Rate limit.** The endpoint is `@RateLimited`. In `RateLimitFilter` it is neither `/token` nor `/login`, so it spends the per-IP bucket under the authorization endpoint's policy (`iam.ratelimit.authorize-capacity`, `iam.ratelimit.authorize-refill-per-minute`).

## Operator settings

| Setting | Effect |
|---|---|
| `user_audiences` of each calling client | Must hold `<issuer>/userinfo`, exactly, with `iam.oidc.issuer` as the issuer. Written by the [operator's declaration](operator-declaration.md) |
| `grants_valid_after` of a client | Raising it makes `/userinfo` refuse the client's older access tokens at once |
| `iam.tenancy.registry-cache-ttl` (`TESSERA_REGISTRY_CACHE_TTL`, `PT30S`) | The longest a tenant suspension takes to make `/userinfo` refuse on each instance |

## What a client must do

- Get the operator to register `<issuer>/userinfo` in the client's `user_audiences`. Request a token for it with `resource=<issuer>/userinfo` (at `/authorize`, or on a refresh when the grant holds several resources).
- Present the token in the header, as `DPoP` with a fresh proof carrying `ath` if the token is DPoP-bound. Never put it in the query string.
- Expect `403 insufficient_scope` for a token without `openid`, and `401 invalid_token` after the operator revokes the client's grants.
