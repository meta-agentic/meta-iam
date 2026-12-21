# Realms and the issuer URL

## The problem

A multi-tenant authorization server must decide, for every request, whose clients, users and keys the request is checked against. That choice is a security boundary: if a caller can steer it, one tenant's credentials might be tried against another's data. It is also an interoperability question. A stock OIDC client knows only an issuer URL, expects `iss` to equal that URL (OpenID Connect Discovery 1.0 §4.3), and expects `(iss, sub)` to identify one user (OpenID Connect Core 1.0 §2).

## The standards

- **OpenID Connect Discovery 1.0** §4 (the issuer and its configuration document) and **RFC 8414** (authorization server metadata, with its path-insertion rule for issuers that have a path).
- **RFC 9207**: the client compares `iss` in the authorization response with the issuer it expects. That is how a client detects a mix-up between two issuers.

## How tessera applies it today (Built)

**A realm is `(tenant, baseline)`.** `RealmKey` pairs a tenant id and a baseline id. Every row a request touches is scoped to the realm by PostgreSQL row-level security. Every access token and ID token carries `realm_tenant` and `realm_baseline` ([ADR-IAM-003](../adr/ADR-IAM-003-tenant-tier-and-path-scoped-issuer.md) D4b). Introspection and `/userinfo` refuse a token whose realm claims do not name the request's realm.

**The realm is chosen in one place, `TenantResolutionFilter`** (`tessera-rest/src/main/java/dev/tessera/iam/adapter/rest/tenancy/TenantResolutionFilter.java`), before any resource runs. There are two modes:

| Mode | How the realm is chosen | When to use it |
|---|---|---|
| **Single-tenant** (`iam.tenancy.fixed-tenant` set) | Every request binds the fixed tenant at the zero baseline. The tenant and baseline headers are ignored, so a caller cannot pick another tenant. | A standalone public origin with no trusted gateway in front ([ADR-IAM-002](../adr/ADR-IAM-002-standalone-public-origin.md)) |
| **Multi-tenant** (no fixed tenant) | From the `X-Tenant-Id` header and, optionally, `X-Baseline-Id` (zero when absent) (`TenantHeaders`). A missing or malformed tenant header is `400`. | Only behind a gateway that sets these headers and strips any value a client sent. The header is a trust boundary, not a credential check |

**One issuer.** Every realm shares the one configured issuer, `iam.oidc.issuer`. It is never derived from the request's `Host` (`DiscoveryResource.issuerFor`). So in multi-tenant mode, tenants share `iss` and the client-assertion audience. The discovery document is then served `Cache-Control: private`, because the same URL answers differently by header. With a fixed tenant it is `public`.

**Refresh checks the realm first.** A refresh token presented at another realm is refused before the client is authenticated, and is neither spent nor burned (`RefreshService`). This is the first half of ADR-IAM-011's step 0.

## Decided, not built: the issuer URL chooses the realm

[ADR-IAM-011](../adr/ADR-IAM-011-realm-chosen-by-issuer-url.md) is Approved. Its open item 4 says "Nothing here is implemented", and the code agrees, apart from the refresh realm check above. What it decides:

- **D1.** With no fixed realm, a realm's issuer is `base/realms/<opaque id>`, and every route of the realm (discovery, JWKS, `/authorize`, `/token`, `/introspect`, `/revoke`, `/end_session`, sign-in, `/userinfo`, `/par`) sits below it. The RFC 8414 location `/.well-known/oauth-authorization-server/realms/<id>` is served too. Naming a realm is not a credential. It decides only whose credentials the request is checked against. `iam.tenancy.fixed-realm` replaces `iam.tenancy.fixed-tenant`.
- **D2.** A realm becomes one opaque, server-minted id. The baseline and the `realm_baseline` claim leave tessera.
- **D3.** Tessera reads no realm-selecting header, and has no extension point for one. `X-Tenant-Id` and `X-Baseline-Id` are removed.
- **D4.** Compatibility is proven by two stock client libraries given only an issuer URL, and by the OpenID Foundation suite.
- **D5.** A realm is created whole by one administrative step. The step mints the id, writes the registry row as `provisioning`, activates a key set, applies the declared clients through the [operator's declaration](operator-declaration.md) use case, and only then sets the realm `active`. Applying declared clients inside that step is left to the change that builds it ([ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D5, "Creating a client: built").

Its "Order of work" runs from step 0 to step 6. Step 0's other half, removing `iam.subject.trust-header`, is not done. Until step 4, multi-tenant mode keeps its shared issuer.

## Operator settings

| Property (environment variable) | Default | Effect |
|---|---|---|
| `iam.tenancy.fixed-tenant` (`TESSERA_FIXED_TENANT`) | empty | A UUID: single-tenant mode. A malformed value refuses to boot |
| `iam.tenancy.registered-tenants` (`TESSERA_REGISTERED_TENANTS`) | empty | Tenants registered in the tenant registry at startup, as the migration role. The fixed tenant is registered without being listed |
| `iam.tenancy.registry-cache-ttl` (`TESSERA_REGISTRY_CACHE_TTL`) | `PT30S` | How long a registry row is cached per instance |
| `iam.oidc.issuer` (`TESSERA_OIDC_ISSUER`) | `http://localhost:${quarkus.http.port}` | The one issuer. Set it to the public origin |

## What a client must do

- **Single-tenant:** configure the issuer URL and nothing else. Check `iss` in the authorization response and in every token against it.
- **Multi-tenant today:** a client does not choose its tenant. The gateway in front of tessera sets `X-Tenant-Id`, and a client that tries to set it must be stripped by that gateway. A relying party that scopes its own data by tenant reads `realm_tenant` from the ID token. Note that tenants share `iss` today.
- **When ADR-IAM-011 ships:** the issuer URL is the realm's own `.../realms/<id>`. A relying party that reads `realm_tenant` or `realm_baseline` must move to a per-user claim or to `iss` first (ADR-IAM-011 D2 consequence 5).
