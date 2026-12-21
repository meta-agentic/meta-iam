# Refresh tokens and their binding

## The problem

Access tokens are short-lived so that a leaked one expires soon. A client that must keep working without sending the user back to sign in needs a refresh token, which is long-lived and therefore valuable to steal. Two things limit what a stolen refresh token is worth:

- **Rotation with reuse detection.** Each use returns a new refresh token. A replayed old one gives away the theft and ends the whole family.
- **Binding.** The refresh must prove the same key the grant was issued to.

Separately, an operator needs a way to revoke every grant a client holds, for example after its credentials leak.

## The standards

- RFC 6749 §6, the refresh grant.
- RFC 9700 §4.14: refresh tokens for public clients must be sender-constrained or rotated, and §4.14.2 covers reuse detection.
- RFC 9449 §5 (DPoP on the token endpoint) and RFC 8705 §3 (certificate-bound tokens) for the binding.

## How tessera applies it

### Built

- **When a refresh token is issued.** On the authorization-code grant, a refresh token is issued only when all of these hold: refresh is enabled, the client is registered for the `refresh_token` grant, `offline_access` is in the grant, and the subject is a UUID (`TokenService.mintRefreshToken`). `client_credentials` never issues one.
- **Families and rotation.** Refresh tokens are opaque. Each token belongs to a family stored in PostgreSQL under row-level security. A refresh spends the presented token and returns its successor. Presenting a superseded token is a replay and revokes the family (`RefreshService`, `DbRefreshTokenStore`). Every failure is `invalid_grant`, except that a client authentication failure is `invalid_client`, so a caller cannot tell which check failed.
- **The realm comes first.** The family's realm is read from stored state. A request at any other realm is refused before the client is authenticated and before anything rotates, so a live token presented at the wrong realm is neither spent nor burned (`RefreshService`, step 2).
- **Audience on refresh (rule A2).** The family stores the resources granted at `/authorize`. A refresh names at most one of them with `resource`, and the new token's `aud` is one resource from that set, narrowed to the client's current `user_audiences`. A refusal is `invalid_target` and spends nothing. See [Audiences](audiences-and-resource-indicators.md).
- **ID token on refresh.** When the grant included `openid`, a refresh also returns a new ID token, without `nonce` (OpenID Connect Core 1.0 §12.2).
- **Reuse grace (optional, off by default).** A confidential client that sends concurrent requests with one refresh token, such as a gateway serving one browser session from several instances, can be given a few seconds of grace. Within that window the token that was just superseded returns the same successor again, and the family is not burned. A public client never gets the grace (`RefreshConfig.reuseGrace`, `RefreshService`).
- **Revoking a client's grants: `grants_valid_after`.** Each client has a `grants_valid_after` time (migration `V21__security_declaration_history.sql`), written only through the [operator's declaration](operator-declaration.md). A refresh family created before that time is refused with `invalid_grant`, live or superseded, and nothing rotates or burns (`RefreshService` step 4a). Refresh-token introspection reports such a family inactive (`IntrospectService`). Since the UserInfo endpoint, `/userinfo` also refuses an access token issued before that time (`UserInfoService`). Access-token introspection does **not** apply it.
- **`/revoke`** revokes a refresh-token family. It does nothing to a self-contained access token (`RevokeService`).

### Decided, not built: a refresh proves the binding

[ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D2 decides that a family stores the binding of its first issuance (`binding_method` and `binding_thumbprint`), that every refresh must prove exactly that binding before anything rotates, and that the new access token keeps the same `cnf`, `token_type`, realm claims and granted scope. [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D1 puts this in the floor.

**The code does not do this yet.** The refresh grant does not read the client's `sender_constraint`. It mints an unbound `Bearer` access token with an empty `scope` for every client, and it carries the realm claims. The source says so in a comment ("NOTE (follow-up): the refreshed access token is not yet sender-constrained", `tessera-api/src/main/java/dev/tessera/iam/application/RefreshService.java`). The root README and the changelog's deployment gate say the same: **a binding holds only until the first refresh.** A refresh is also not counted in `iam.token.sender_constraint`.

The rotation rule per profile ([ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D5: rotate under `standard`, no rotation under `fapi2`) applies to `standard` only today, because `fapi2` is not available.

## Operator settings

| Property (environment variable) | Default | Effect |
|---|---|---|
| `iam.refresh.enabled` (`RefreshConfig`) | `true` | Master switch for issuing and redeeming refresh tokens |
| `iam.refresh.refresh-token-ttl` (`RefreshConfig`) | `P30D` | How long a family stays redeemable |
| `iam.refresh.reuse-grace` (`RefreshConfig`) | `PT0S` (off) | The grace window for confidential clients. Keep it to seconds. A positive value needs `iam.refresh.successor-key` |
| `iam.refresh.successor-key` (`RefreshConfig`) | none | A base64 key of at least 32 bytes, used to derive successor secrets so that every node gives the same successor. A server secret: take it from your secret manager |
| `grants_valid_after` of each client | none | Set by the [operator's declaration](operator-declaration.md). Raising it revokes the client's older grants. Moving it earlier or clearing it makes the refused families usable again, a stolen one included, and is logged at warning level ([ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D5 consequence 5) |

The `iam.refresh.*` properties are defined in `tessera-rest/src/main/java/dev/tessera/iam/adapter/rest/config/RefreshConfig.java`. They have no entry in `application.properties`.

## What a client must do

- Ask for `offline_access` if it needs a refresh token, and be registered for the `refresh_token` grant.
- Store the newest refresh token after every refresh, and never use an older one: a replay ends the whole family and signs the user out.
- Serialise refreshes within one session, unless the operator has set a reuse grace for this confidential client.
- Send `resource` on refresh when the grant holds more than one resource. With exactly one, it may be left out.
- **Today**, expect the refreshed access token to be an unbound `Bearer` token with no `scope`, even for a `dpop` client. Do not rely on that: once D2 is built, a refresh by a `dpop` client will need a DPoP proof made with the same key.
