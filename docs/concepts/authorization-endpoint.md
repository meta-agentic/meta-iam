# The authorization endpoint

## The problem

The authorization endpoint is where a browser arrives with a relying party's request. Four things can go wrong there:

- It must never deliver a code or an error to a URI the client did not register, or it becomes an open redirect.
- Script on other origins must never be able to read its answers (RFC 9700 §2.6).
- Some relying parties send the request as a form `POST`. A deny-by-default CORS policy would refuse them, because the browser attaches their page's `Origin`.
- It is a public, unauthenticated endpoint, so it must be rate-limited per client, whether the `client_id` arrives in the query string or in a form body.

## The standards

- **RFC 6749 §4.1** and **OpenID Connect Core 1.0 §3.1.2**: the code flow. §3.1.2.1 requires both `GET` (query parameters) and `POST` (form-encoded).
- **RFC 7636**: PKCE. **RFC 8707**: `resource`. **RFC 9207**: `iss` in the response.
- **RFC 9700 §2.6**: the authorization endpoint must not answer cross-origin requests. **RFC 9700 §4.1**: exact redirect URI matching.

## How tessera applies it (Built)

`GET /authorize` and `POST /authorize` (form-encoded) share one path in `AuthorizeResource` (`tessera-rest/src/main/java/dev/tessera/iam/adapter/rest/AuthorizeResource.java`): the same checks, the same sign-in hand-off and the same answers. A `POST` reads its parameters from the body only. Its query string is never read.

**The request.** Required parameters are `response_type=code`, `client_id`, `redirect_uri`, `state` and `code_challenge` (with `code_challenge_method` `S256` or omitted). `nonce` is optional, and an empty value counts as absent. `scope` and repeated `resource` are optional. A structural error is answered with `400`, never redirected.

**Validation, in order** (`ClientRequestCheck`):

1. The client exists and is registered for `authorization_code`.
2. The `redirect_uri` is registered for it, by exact match.
3. Every scope is registered for the client (`openid` excepted) and served in the realm.
4. Every `resource` is in the client's `user_audiences`, and that list is not empty.

Steps 1 and 2 fail with a non-redirectable `400`. Steps 3 and 4 fail with `invalid_scope` or `invalid_target`, redirected to the now-verified redirect URI with `state` and `iss`. A suspended tenant gets a `403` page with no redirect (`@RefusesSuspendedTenant`).

**Sign-in.** With no `tessera_session` cookie, the request is parked and the browser is sent `303` to `/signin?txn=…`. A `tessera_authz` cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, path `/signin`) binds the request to this browser. The hosted page posts to its own origin with a synchronizer token. On success it answers the parked request with `303` to the redirect URI carrying `code`, `state` and `iss`. With a session, `/authorize` answers with `302` directly. Every authorization response carries `iss` (`AuthorizationResponses`). The look of the page follows the client's theme ([sign-in themes](../sign-in-themes.md), [ADR-IAM-008](../adr/ADR-IAM-008-sign-in-page-themes.md)).

**Outside CORS, with one origin exemption** (`tessera-server/src/main/java/dev/tessera/iam/launcher/edge/AuthorizeCorsExclusion.java`). Every `Access-Control-*` header is stripped from responses to `/authorize` and `/end_session`. So even an origin listed in `TESSERA_CORS_ORIGINS` can neither preflight nor read them. For exactly one request, a form-encoded `POST` to `/authorize`, the `Origin` header is removed before the CORS filter reads it. A browser submits such a form as a top-level navigation, not a CORS request, and without this exemption the deny-by-default policy would answer `403` to every relying party not listed. Nothing else changes:

- the response still carries no CORS header;
- a preflight is still refused;
- a `GET`, or a `POST` of another media type, is checked as before.

The request is protected as a `GET` is: the code goes only to an exactly registered redirect URI, carries the client's `state`, and is bound to the PKCE challenge. The filter runs at priority 310, ahead of the CORS filter at 300.

**Rate limits** (`RateLimitFilter`, `FormClientRateLimitFilter` in `tessera-rest/src/main/java/dev/tessera/iam/adapter/rest/ratelimit/`). Keys always include the tenant.

- A `GET` spends a per-client bucket keyed on the query `client_id` and a per-IP backstop.
- A form `POST` is first bounded before anything reads its body. A declared length over `iam.ratelimit.authorize-form-max-bytes` is `413`, and no declared length is `411`, whether the limiter is on or off. It then spends the per-IP backstop. Once the endpoint has parsed the form, `FormClientRateLimitFilter` spends **the same per-client bucket a `GET` with that `client_id` spends**. A missing or blank `client_id` spends only the per-IP bucket.
- A refusal is a generic `429` with `Retry-After` that does not say which key tripped.
- The source IP is best effort, because `X-Forwarded-For` is not trusted. IP is never the sole basis of a decision.

The decisions are [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D1 (exact redirects, `iss`, no CORS on `/authorize`), [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D3 (`resource` at `/authorize`) and [ADR-IAM-004](../adr/ADR-IAM-004-end-user-session-and-consent.md) (the session and consent).

## Operator settings

| Property (environment variable) | Default | Effect |
|---|---|---|
| `iam.ratelimit.enabled` (`TESSERA_RATELIMIT_ENABLED`) | `true` | The ingress limiter |
| `iam.ratelimit.authorize-capacity`, `iam.ratelimit.authorize-refill-per-minute` (`TESSERA_RATELIMIT_AUTHORIZE_CAPACITY`, `TESSERA_RATELIMIT_AUTHORIZE_REFILL`) | `60`, `60` | The per-client and per-IP buckets of `/authorize` |
| `iam.ratelimit.authorize-form-max-bytes` (`TESSERA_RATELIMIT_AUTHORIZE_FORM_MAX_BYTES`) | `8192` | The largest form body accepted at `POST /authorize` |
| `iam.ratelimit.max-tracked-keys` (`TESSERA_RATELIMIT_MAX_KEYS`) | `100000` | The limiter's memory bound |
| `quarkus.http.cors.origins` (`TESSERA_CORS_ORIGINS`) | empty | Never needed for `/authorize`, either method |
| `iam.authflow.sign-in-ttl` (`TESSERA_SIGN_IN_TTL`) | `PT10M` | How long a parked request may wait on the sign-in page |
| `iam.login.session-ttl` (`TESSERA_LOGIN_SESSION_TTL`) | `PT8H` | The `tessera_session` lifetime |

## What a client must do

- Send `response_type=code`, `client_id`, an exactly registered `redirect_uri`, a fresh `state` and a PKCE `S256` `code_challenge`. Add `nonce` if you want it in the ID token, and `resource` to narrow the grant.
- Use either a top-level `GET` or a top-level form `POST` (`application/x-www-form-urlencoded`) from your page. Do not call `/authorize` with `fetch` or XHR: it never answers cross-origin.
- On the redirect back, check `state`, then `iss`, before redeeming the `code`. Redeem it within the code lifetime (one minute by default), once.
