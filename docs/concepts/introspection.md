# Introspection

## The problem

A resource server that cannot, or should not, validate tokens locally asks the authorization server whether a token is active. That endpoint becomes an oracle: unless it is protected, anyone can probe stolen tokens, and a resource server can read the contents of tokens that were meant for someone else. Once tokens are issued per resource, the answer must also depend on who is asking.

## The standards

- **RFC 7662**, OAuth 2.0 Token Introspection. §2.1 gives the request, §2.2 the response, and §4 says the endpoint must be protected and that the authorization server should decide, per caller, whether the token may be revealed.
- **RFC 9449** §6.2: introspection reports a DPoP-bound token's `cnf.jkt` and `token_type`, and the resource server checks the proof itself.
- **RFC 7523** client assertions, for callers that authenticate by key.

## How tessera applies it (Built)

`POST /introspect`. The service is `tessera-api/src/main/java/dev/tessera/iam/application/IntrospectService.java`.

**Who may call.** Only a confidential client, authenticated by the method it is registered for: a client secret (Basic or form) or a JWT client assertion (`private_key_jwt` or a workload identity), verified as at `/token`. A public client cannot introspect, so discovery never lists `none` for this endpoint (`OidcCapabilities.INTROSPECTION_AUTH_METHODS`). An authentication failure is the only error the endpoint reports. Every other negative outcome is `{"active": false}`: unknown, malformed, expired, superseded, foreign-realm, or a suspended tenant.

**Refresh tokens.** A refresh token is active only if all of these hold: it was issued to the calling client, it is the family's live token, it has not expired, and its family was not created before the client's `grants_valid_after`. The response echoes only `sub`, `exp` and `iat`.

**Access tokens: active per audience.** An access token is active only when it meets all of these:

1. It verifies under the realm's published keys and names this realm in its `realm_tenant` and `realm_baseline` claims.
2. It has not expired, and its `iss` is this issuer.
3. **Either** its `aud` contains the calling client's `resource_identifier` (the caller is the resource the token is for), **or** the token was issued to the calling client.

A client that is not a resource server sees only its own tokens. The rule is [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D3. Its open item 3 records that the maintainers first asked for an echo only, and recommends this comparison because RFC 7662 §4 requires it once tokens are per resource.

**The true `token_type`.** An active access token's response carries `scope`, `client_id`, `sub`, `token_type`, `exp`, `iat`, `jti`, `iss`, `aud` and `cnf`. `token_type` is `DPoP` when `cnf` holds `jkt`, and `Bearer` otherwise (`AccessTokenIntrospectorPort.VerifiedAccessToken.tokenType`). A certificate-bound token is therefore `Bearer` with `cnf["x5t#S256"]`.

**The binding is not checked here.** The introspection call carries no proof from the original request, so tessera cannot check it. The resource server compares `cnf` and `token_type` with the request it received (RFC 9449 §6.2).

**Access-token state is signature plus expiry.** A self-contained access token stays active until its `exp`, even if its session or refresh family is revoked later. `grants_valid_after` is **not** applied to access tokens here. The UserInfo endpoint does apply it (see [The UserInfo endpoint](userinfo.md)). Short access-token lifetimes are the control.

## Operator settings

| Setting | Effect |
|---|---|
| `resource_identifier` of the resource server's client | Set by the [operator's declaration](operator-declaration.md). Without it, the client is not a resource and sees only tokens issued to itself |
| `iam.client-assertion.introspection-replay-cache-max-entries-per-client` (`ClientAssertionConfig`, default `1000`) | The `jti` budget per client at `/introspect` and `/revoke`, kept apart from the `/token` budget. A client at the cap is refused there (`401 invalid_client`), never at `/token` |
| `iam.client-assertion.replay-cache-max-entries-per-realm`, `iam.client-assertion.replay-cache-max-entries` | The per-realm and total caps, applied to each budget separately |
| `iam.tenancy.registry-cache-ttl` (`TESSERA_REGISTRY_CACHE_TTL`, `PT30S`) | The longest a tenant suspension takes to make that tenant's tokens introspect as inactive on each instance |

## What a resource server must do

- Register as a confidential client with its `resource_identifier`, and authenticate to `/introspect` with a secret or a key.
- Check `aud`, then check the binding against its own request: a DPoP proof with `ath` whose key matches `cnf.jkt`, or the connection's certificate against `cnf["x5t#S256"]`.
- Cache the answers rather than introspecting on every request, especially when it authenticates by assertion, since each call spends a `jti`.
- For an action that cannot be undone, introspect instead of trusting a cached answer. Remember that an access token's revocation is visible only at its expiry.
