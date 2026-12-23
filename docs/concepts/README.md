# Concepts

This guide is for two readers: the **integrator** who writes a client or a resource server against tessera, and the **operator** who deploys it. Each page takes one concept and answers five questions:

1. **The problem** it solves.
2. **The standard** it follows.
3. **How tessera applies it**, citing the code that does it.
4. **The operator settings**, with the property names and environment variables copied from `tessera-server/src/main/resources/application.properties` or from the configuration class that defines them.
5. **What a client must do.**

The decisions behind these concepts are in the [architecture decision records](../adr/README.md). This guide explains the concepts and links the records. It does not restate them. Where a record and the code disagree, the page describes the code and names the record. Every such case is also listed [below](#where-the-code-and-the-records-differ).

Each page marks its parts as **Built** (on `main` today) or **Decided, not built** (an approved or accepted record says it will be so; the code does not do it yet). Do not build against a part marked *Decided, not built*.

## Pages

| Page | Concept | Standards |
|---|---|---|
| [Sender-constrained tokens](sender-constraint.md) | Each client has one binding mode: DPoP (the default), mTLS or none. Includes a sign-in with DPoP, step by step | RFC 9449, RFC 8705, RFC 9700 |
| [Refresh tokens and their binding](refresh-tokens.md) | Rotation, reuse detection and the reuse grace. Revoking a client's grants. The refresh binding that is decided but not yet built | RFC 6749 §6, RFC 9700 §4.14 |
| [Audiences and resource indicators](audiences-and-resource-indicators.md) | `aud` names the API a token is for, chosen with `resource` | RFC 8707, RFC 9068 |
| [Introspection](introspection.md) | Who may introspect which token, answered per audience, with the true `token_type` | RFC 7662, RFC 9449 §6.2 |
| [The UserInfo endpoint](userinfo.md) | A resource with its own audience. It checks the DPoP `ath` and honours a revocation of the client's grants | OpenID Connect Core 1.0 §5.3, RFC 9449 §7 |
| [Scopes: installation, realm and client](scopes.md) | Three sets that narrow one another, `invalid_scope`, and the claim filter | RFC 6749 §3.3, OpenID Connect Core 1.0 §5.4 |
| [The security floor and tenant profiles](security-floor-and-profiles.md) | What no setting lowers, and `standard` versus `fapi2` | RFC 9700, FAPI 2.0 Security Profile |
| [Realms and the issuer URL](realms-and-issuer.md) | How a request finds its realm today (a header or a fixed tenant), and the decided move to the issuer URL | RFC 8414, OpenID Connect Discovery 1.0 |
| [The operator's security declaration](operator-declaration.md) | The startup file that sets profiles, catalogues, binding modes and audiences, and creates clients. Covers its revision rule and the `security_history` table | RFC 7591 §3.2.2 (refusal model) |
| [Discovery that tells the truth](discovery.md) | Discovery advertises only what is enforced: `none` only where public clients are served, `iss` in responses, and the revocation and introspection metadata | OpenID Connect Discovery 1.0, RFC 8414, RFC 9207 |
| [The authorization endpoint](authorization-endpoint.md) | `GET` and form `POST /authorize`, the origin exemption, the per-client rate limit and the hosted sign-in | OpenID Connect Core 1.0 §3.1.2.1, RFC 9700 §2.6 |
| [Delegated clients and `act`](delegation-and-act.md) | Agents and back-ends-for-frontends named as actor, and why token exchange is not the route for a back-end-for-frontend. Decided, not built | RFC 8693, RFC 10017 |

Related material elsewhere in the repository:

- the [threat model](../security/threat-model.md) and the [RFC 9700 checklist](../security/rfc9700-checklist.md);
- [BFF delegation: two routes compared](../research/bff-delegation-route-comparison.md), the comparison behind the delegation page;
- [Quarkus OIDC and DPoP on the code flow](../research/quarkus-oidc-dpop-code-flow-2026-11.md), for a Quarkus back end that must send DPoP proofs;
- [sign-in page themes](../sign-in-themes.md);
- the configuration table in the root [README](../../README.md#using-tessera).

## Words used throughout

- **Realm.** The unit of isolation: today a `(tenant, baseline)` pair (`RealmKey`). Every row a request touches is scoped to it by row-level security. See [Realms and the issuer URL](realms-and-issuer.md).
- **Tenant registry.** The `tenant` table: one row per tenant, holding its security profile and its scope catalogue. Only the administrative database role can write it.
- **Client.** A row of `oauth_client`. The client registration includes `sender_constraint`, `user_audiences`, `audiences`, `resource_identifier` and `grants_valid_after`.
- **Token for a person.** An access token from the authorization-code or refresh grant. Its `sub` is a user.
- **Token for the client itself.** An access token from `client_credentials`. Its `sub` is the `client_id`.
- **The declaration.** The operator's JSON file, applied at startup. See [The operator's security declaration](operator-declaration.md).

## Where the code and the records differ

Each page describes the code. These are the places where an approved or accepted record says something else. Each is a gap the record already plans to close, or one it does not mention. A row whose gap has closed stays, marked **Closed** with the date, so that the numbers do not move.

| # | Record says | Code does today | Page |
|---|---|---|---|
| 1 | [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D2 and [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D1 ("Refresh"): a refresh proves the family's binding, and the new access token keeps `cnf`, `token_type` and the granted scope | The refresh grant does not read the client's mode. It mints an unbound `Bearer` access token with an empty `scope` for every client (`RefreshService`, the "NOTE (follow-up)" comment) | [Refresh tokens](refresh-tokens.md) |
| 2 | ADR-IAM-009 rule table (the paragraph after it): a `client_credentials` token names one of the client's `audiences`, by rule A1 | **Closed** (2026-12-23). The code does this: `ClientCredentialsService` chooses through `ResourceIndicators.clientAudience`, and the record's status log records it | [Audiences](audiences-and-resource-indicators.md) |
| 3 | ADR-IAM-010 D1 ("Sign-in"): `POST /login` and `iam.subject.trust-header` are removed | Both still exist: `LoginResource` serves `POST /login`, and `iam.subject.trust-header` is in `application.properties`, default `false` | [Security floor](security-floor-and-profiles.md) |
| 4 | [ADR-IAM-011](../adr/ADR-IAM-011-realm-chosen-by-issuer-url.md) D1 to D5: the issuer URL alone chooses the realm, and no header does | No part of it is built. The realm comes from `X-Tenant-Id` and `X-Baseline-Id`, or from `iam.tenancy.fixed-tenant`, and one issuer (`iam.oidc.issuer`) serves every realm. Only the first half of its step 0 is in the code: refresh compares the token's realm before it rotates anything | [Realms](realms-and-issuer.md) |
| 5 | [ADR-IAM-007](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md) and its Amendment 1: token exchange, `act`, lineage, and a back-end-for-frontend marked as an agent | Not built. The token-exchange grant is excluded at compile time (`GrantType`) | [Delegation](delegation-and-act.md) |
| 6 | ADR-IAM-010 D3 and D4: `fapi2`, PAR, `dpop_jkt`, and a DPoP `jti` store shared across instances | Not built. `fapi2` is refused wherever it appears (`SecurityProfile.isAvailable`) | [Security floor](security-floor-and-profiles.md) |
| 7 | ADR-IAM-009 D5: `grants_valid_after` refuses refresh families created before it | It does that, and refresh introspection follows. Since the UserInfo endpoint it also refuses older access tokens at `/userinfo`. Access-token introspection does not apply it | [Refresh tokens](refresh-tokens.md), [Introspection](introspection.md) |
| 8 | ADR-IAM-010 D6: startup fails on out-of-bound values (a code lifetime above 60 seconds, an access-token lifetime above one hour, a DPoP `proof-max-age` above five minutes, and others), and `/authorize`'s redirect becomes a `303` | The one D6 ceiling found in the code is a trusted issuer's assertion lifetime of at most `PT1H` (`TrustedIssuerJwks`). No startup check was found for the code, access-token or DPoP proof bounds it names. A signed-in user's redirect from `/authorize` is a `302` (`AuthorizeResource`), and the hosted sign-in page answers with `303` | [Security floor](security-floor-and-profiles.md) |
| 9 | ADR-IAM-010 D2 ("What it means for discovery") describes the discovery document as publicly cacheable with no `Vary` | **Closed** (2026-12-23). The record's status log now says that wording describes the earlier code: in multi-tenant mode the document is served `Cache-Control: private` on purpose, and `public` only with a fixed tenant (`DiscoveryResource.cacheControl`), as ADR-IAM-011's "Order of work" note asks | [Discovery](discovery.md) |
