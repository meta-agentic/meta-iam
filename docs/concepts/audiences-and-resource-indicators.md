# Audiences and resource indicators

## The problem

A token whose `aud` lists many APIs, or names none, can be replayed by any one of those APIs against the others. Worse, an API that accepts any token from the issuer can be handed a token minted for something else. If each token names exactly the API it is for, then a token that leaks from one API is useless at the next. The client needs a standard way to say which API it wants a token for.

## The standards

- **RFC 8707**, Resource Indicators for OAuth 2.0. The `resource` parameter at `/authorize` and at `/token` names the protected resource by an absolute URI with no fragment (§2).
- **RFC 9068**, the JWT profile for access tokens: `aud` identifies the resource server, and that server must check it.
- **RFC 9700** §2.3 recommends audience-restricted access tokens.

## How tessera applies it

### Two lists per client

| Column | Used by | Meaning |
|---|---|---|
| `oauth_client.user_audiences` (migration `V19__per_resource_audience.sql`, not null, starts empty) | The authorization-code and refresh grants | The resources a token **for a person** may name |
| `oauth_client.audiences` (migration `V8__oauth_client_credentials_registration.sql`) | `client_credentials` only | The resources a token **for the client itself** may name |

Neither list feeds the other. Values are compared by exact string, with no normalisation. A value must be an absolute URI with no fragment and no whitespace (`ResourceIndicators.isResourceIdentifier`), and the realm's issuer is never an audience.

### Tokens for a person: rules A1 and A2 (Built)

The rules live in `tessera-domain/src/main/java/dev/tessera/iam/domain/client/ResourceIndicators.java` and are decided in [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D3.

1. **At `/authorize`** (`ResourceIndicators.grantSet`): the request may name some of the client's `user_audiences` with `resource`. The grant holds the named set, or the whole list if none is named. A client with an empty list obtains no token for a person: `invalid_target` at `/authorize`. A named resource that is not registered is also `invalid_target`.
2. **At `/token`** (rule A1) and **on refresh** (rule A2) (`ResourceIndicators.audience`): the candidates are the grant's set, intersected with the client's **current** list, minus the issuer. If the request names one resource, it must be a candidate. If it names none, there must be exactly one candidate. Naming two or more is refused. Each failure is `invalid_target`.
3. The token's `aud` is therefore always **one** resource. An audience removed from the client leaves its existing grants at once, and an audience added later never enters an existing grant or refresh family.

`TokenService` applies A1 on the code grant, and `RefreshService` applies A2 before anything rotates.

### Tokens for the client itself: `client_credentials` (Built, differs from the record)

`ClientCredentialsService` (`tessera-api/src/main/java/dev/tessera/iam/application/ClientCredentialsService.java`):

- A client with no registered `audiences` gets no token (`unauthorized_client`).
- A request with `resource` values must name only registered audiences, otherwise `invalid_target`. The token's `aud` is **every** value named.
- A request with **no** `resource` gets **every** registered audience in `aud`.

> **Code and record differ.** The ADR-IAM-009 rule table says a `client_credentials` token names one of its audiences, chosen by rule A1, and the record itself notes that "today a request with no `resource` gets them all". [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D1's one-audience row covers tokens for a person. Until this changes, register a `client_credentials` client with only the audiences it needs, or have it always send one `resource`.

### The client's own resource identifier

`oauth_client.resource_identifier` (V19) names the resource a client **is**, when that client is also a resource server. Introspection uses it: a resource server sees a token as active only if the token's `aud` holds its identifier, or if the token was issued to it. See [Introspection](introspection.md). The UserInfo endpoint has its own fixed audience, `<issuer>/userinfo`. See [The UserInfo endpoint](userinfo.md).

## Operator settings

There is no property: the lists are registration data, written through the [operator's declaration](operator-declaration.md) (`user_audiences`, `resource_identifier`, and `audiences` when the declaration creates a client) and recorded in `security_history`. Removing an audience logs at warning level. A declared value that is not an absolute URI, or that equals the issuer, fails startup.

**Before the cut-over**, every relying party on the code flow must have a non-empty `user_audiences`. A client with an empty list gets `invalid_target` at `/authorize` (root README, "`oauth_client.user_audiences`").

## What a client must do

- **On the code flow:** send `resource` at `/authorize` to narrow the grant to the APIs this sign-in needs. At `/token` and on refresh, send one `resource` when the grant holds several, and expect a token for exactly that one. To call several APIs, refresh once per API.
- **On `client_credentials`:** send `resource` naming the API. Today, leaving it out yields a token for every registered audience.
- **A resource server** must check that `aud` contains its own identifier (RFC 9068 §4) and refuse any other token.
