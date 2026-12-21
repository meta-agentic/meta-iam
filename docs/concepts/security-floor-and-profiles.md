# The security floor and tenant profiles

## The problem

A configurable server is only as safe as its weakest setting, and in a multi-tenant server one tenant's lenient setting must not weaken another tenant. Some protections should never be configurable at all. Others, such as the FAPI 2.0 requirements, are worth the integration cost for some tenants and not for others. Operators need both: a floor that no setting lowers, and a named, tested profile above it, chosen per tenant.

## The standards

- **RFC 9700**, OAuth 2.0 Security Best Current Practice: the baseline the floor and `standard` follow. Tessera's [RFC 9700 checklist](../security/rfc9700-checklist.md) maps it section by section.
- **FAPI 2.0 Security Profile**: the target of the `fapi2` profile.
- **RFC 9207**: `iss` in the authorization response, which is part of the floor.

## How tessera applies it

The decision is [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md): D1 for the floor, D2 for the profiles, D3 and D4 for what `fapi2` requires, D6 for the bounded values.

### The floor (D1)

D1 lists what holds for every tenant on every profile. Its state in the code:

| Floor row | State in the code |
|---|---|
| Code flow with PKCE `S256`, no implicit flow, no password grant | **Built.** `response_types_supported` is `code` only, `code_challenge_methods_supported` is `S256` only, and the grant set has no password grant (`OidcCapabilities.enforced`) |
| Exact-match redirects | **Built.** `ClientRequestCheck` compares the registered list exactly, and an unregistered URI is a non-redirectable `400` |
| Codes: single use, at most 60 seconds | **Built (default).** A code is consumed once (`TokenService`), and `iam.authflow.code-ttl` defaults to `PT1M` (`AuthFlowConfig`). D6's startup check of the bound was not found in the code |
| `iss` always in the authorization response, and `/authorize` never answers CORS | **Built.** See [Discovery](discovery.md) and [The authorization endpoint](authorization-endpoint.md) |
| A scope beyond the client's registration is `invalid_scope` | **Built**, and narrowed further by the realm (see [Scopes](scopes.md)) |
| Sign-in on the hosted page only: `POST /login` and `iam.subject.trust-header` removed | **Not as decided.** Both still exist. `POST /login` is served (`LoginResource`), and `iam.subject.trust-header` (`TESSERA_TRUST_SUBJECT_HEADER`) is still a property, default `false`. With it off, any inbound `X-Subject-Id` is stripped and only a session cookie establishes a subject |
| Public clients always bound by DPoP | **Built.** A public client's mode is always `dpop` (`PublicClient.senderConstraint`). Its refreshed tokens are not bound yet (see [Refresh tokens](refresh-tokens.md)) |
| Agents and exchange clients authenticate with a key and are always bound | **Not applicable yet.** There are no such clients (see [Delegation](delegation-and-act.md)) |
| A token for a person names one API, never the issuer | **Built** ([Audiences](audiences-and-resource-indicators.md)) |
| A refresh proves the binding | **Decided, not built** ([Refresh tokens](refresh-tokens.md)) |
| Asymmetric signing only | **Built.** The signing-algorithm model cannot represent `none` or an HMAC (`OidcCapabilities.asymmetricSigningAlgValues`) |
| Discovery advertises exactly what is enforced | **Built** ([Discovery](discovery.md)) |
| D6's limits fail startup | **Mostly not built.** The one D6 ceiling found in the code is a trusted issuer's assertion lifetime of at most `PT1H` (`TrustedIssuerJwks.MAX_LIFETIME_CEILING`). D6 also says `/authorize` answers with `303`. A signed-in user's redirect from `/authorize` is a `302` (`AuthorizeResource`). The hosted sign-in page answers with `303` |

### Profiles (D2)

A tenant has one profile, stored in the tenant registry (migration `V16__tenant_registry.sql`), which only the administrative database role can write. The profile is set by the [operator's declaration](operator-declaration.md).

| Profile | State |
|---|---|
| `standard` | **Built**, and the default. The floor plus secure defaults a mainstream OIDC library can meet: every client binds its tokens unless the operator allows and declares otherwise, and secrets are offered |
| `fapi2` | **Decided, not built.** `SecurityProfile.isAvailable` is true only for `standard`, and `ProfileConformance` admits no client under `fapi2`. A tenant stored on `fapi2` is refused at `/token` (`invalid_client`), and its clients fail authentication at `/introspect` and `/revoke`. A declaration naming `fapi2` fails startup. PAR, `dpop_jkt` and a shared DPoP `jti` store (D4) are not built either |

**How a profile is enforced.** One domain function, `ProfileConformance.check`, runs after client authentication on every endpoint that authenticates a client (through `ClientProfileCheck`). A client that does not meet its tenant's profile gets `invalid_client`. So raising a tenant needs no migration: its non-conforming clients stop at once.

**A tenant that is not admitted gets nothing.** A tenant missing from the registry, or suspended there, gets no token: `/token` answers `401 invalid_client`, worded like a failed authentication, and an unreadable registry answers `503` (`TenantAdmission`, root README).

## Operator settings

| Property (environment variable) | Default | Effect |
|---|---|---|
| `iam.security.minimum-profile` (`TESSERA_MINIMUM_PROFILE`) | `standard` | The lowest profile the deployment serves. Only `standard` is accepted today. Any other value refuses to boot |
| `iam.security.allow-unbound-clients` (`TESSERA_ALLOW_UNBOUND_CLIENTS`) | `false` | Lets a confidential client registered `none` get `Bearer` tokens on `standard`. Never applies to a public client or under `fapi2` |
| `iam.subject.trust-header` (`TESSERA_TRUST_SUBJECT_HEADER`) | `false` | **Leave it off.** Turned on, `X-Subject-Id` is trusted as the signed-in user, which is a full authentication bypass unless every path to the server strips it. D1 decides to remove it |
| `iam.tenancy.registered-tenants` (`TESSERA_REGISTERED_TENANTS`) | empty | Tenants registered at startup, on `standard` and active. A registered tenant is never changed by this step |
| `iam.tenancy.registry-cache-ttl` (`TESSERA_REGISTRY_CACHE_TTL`) | `PT30S` | How long each instance caches a registry row, so the longest a suspension takes to apply |
| A tenant's `profile` in the [declaration](operator-declaration.md) | `standard` | Raising is immediate. Lowering logs at warning level |

## What a client must do

- Meet the floor: PKCE `S256`, an exactly registered redirect URI, scopes within its registration, a DPoP key if it is a public client, and a `resource` for the API it calls.
- Check `iss` in every authorization response.
- Do not plan on `fapi2` until the record's plan steps 3 to 7 have shipped. A relying party that needs `fapi2` should prove its library first (ADR-IAM-010, "The plan").
