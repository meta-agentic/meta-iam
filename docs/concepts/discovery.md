# Discovery that tells the truth

## The problem

Client libraries configure themselves from the discovery document. A document that advertises something the server refuses produces failures that are hard to diagnose. A document that leaves out something the server enforces leaves clients on weaker defaults: for example, RFC 8414 makes `client_secret_basic` the assumed method when an endpoint's auth methods are not listed. And a client that cannot tell which issuer sent an authorization response is open to mix-up attacks.

## The standards

- **OpenID Connect Discovery 1.0** §3 and **RFC 8414** §2: the metadata members and their defaults.
- **RFC 9207**: `iss` in every authorization response, and `authorization_response_iss_parameter_supported`.
- **RFC 9449 §5.1**: `dpop_signing_alg_values_supported`. **RFC 8705 §3.3**: `tls_client_certificate_bound_access_tokens`.
- **RFC 7009** and **RFC 7662**: the revocation and introspection endpoints, with their auth-method and signing-algorithm members.

## How tessera applies it (Built)

`GET /.well-known/openid-configuration` (`DiscoveryResource`). Every `*_supported` value is copied from one capability set, `OidcCapabilities.enforced(profile, clientCredentials, certificatesBelieved)` (`tessera-domain/src/main/java/dev/tessera/iam/domain/oidc/OidcCapabilities.java`). The endpoints enforce the same set, so the document cannot advertise what the server would refuse. The endpoint URLs are derived from the configured issuer (`DiscoveryDocument.forIssuer`), never from the request's `Host`. They are `/authorize`, `/token`, `/userinfo`, `/jwks`, `/end_session`, `/revoke` and `/introspect`.

What the document says, and why:

| Member | Value | Rule |
|---|---|---|
| `response_types_supported`, `code_challenge_methods_supported` | `code`, `S256` | The floor |
| `grant_types_supported` | `authorization_code`, `refresh_token`, plus `client_credentials` while `iam.client-credentials.enabled` is on | Advertised exactly when served |
| `token_endpoint_auth_methods_supported` | `client_secret_basic` and `client_secret_post`. `private_key_jwt` where `client_credentials` is served, because that is the one grant that accepts an assertion (`TokenResource` refuses an assertion on any other grant). `none` exactly where the profile admits public clients (`ProfileConformance.admitsPublicClients`, true for `standard`) | `tls_client_auth` is never listed: no mTLS client authentication is verified |
| `token_endpoint_auth_signing_alg_values_supported` | `ES256`, `PS256`, `RS256`, where `client_credentials` is served | |
| `revocation_endpoint` and its auth methods and algorithms | Secrets, `private_key_jwt`, and `none` where public clients are served, so a public client can revoke its own tokens (RFC 7009 §2.1) | Listed because RFC 8414 would otherwise imply `client_secret_basic` alone |
| `introspection_endpoint` and its auth methods and algorithms | Secrets and `private_key_jwt`, **never** `none` | A public client cannot introspect (RFC 7662 §4) |
| `authorization_response_iss_parameter_supported` | `true` | Every authorization response, success or error, from `/authorize` or the hosted sign-in and consent steps, carries `iss` (`AuthorizationResponses`) |
| `dpop_signing_alg_values_supported` | `ES256` | The only algorithm the proof validator accepts |
| `tls_client_certificate_bound_access_tokens` | `true` only where client certificates are believed | See [Sender-constrained tokens](sender-constraint.md) |
| `id_token_signing_alg_values_supported` | Derived from the signing-algorithm model, which can only hold asymmetric algorithms | No `none` and no HMAC |
| `scopes_supported` | Installation ∩ realm with a fixed tenant. The installation's set in multi-tenant mode | See [Scopes](scopes.md) |
| `claims_supported` | Exactly what an ID token can carry: the registered claims, `realm_tenant`, `realm_baseline`, `email`, `email_verified`, `name` | `OidcCapabilities.ID_TOKEN_CLAIMS` |
| `userinfo_endpoint` | `<issuer>/userinfo` | See [The UserInfo endpoint](userinfo.md) |

**One document per deployment, for now.** Every tenant the deployment serves is on `standard`, so the `standard` set is exactly what is enforced. With a fixed tenant, the document is `Cache-Control: public`. In multi-tenant mode it is `private`, because one URL answers per header. The `max-age` comes from `iam.oidc.jwks.cache-ttl-seconds`, deliberately shorter than the signing key's pending dwell (`iam.oidc.pending-dwell-seconds`), so that verifiers fetch a new key before it signs.

**Not served:** `/.well-known/oauth-authorization-server` (the RFC 8414 location), `pushed_authorization_request_endpoint` and `dpop_jkt` support. Per-realm documents and the RFC 8414 location are steps 4 and 5 of [ADR-IAM-011](../adr/ADR-IAM-011-realm-chosen-by-issuer-url.md)'s order of work. PAR and `dpop_jkt` are [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D4.

The record behind this page is ADR-IAM-010 D1 ("Discovery advertises exactly what this issuer enforces") and D6.

## Operator settings

| Property (environment variable) | Effect on discovery |
|---|---|
| `iam.oidc.issuer` (`TESSERA_OIDC_ISSUER`) | `issuer` and every endpoint URL |
| `iam.client-credentials.enabled` (`TESSERA_CLIENT_CREDENTIALS_ENABLED`) | Adds or removes `client_credentials`, `private_key_jwt` at the token endpoint, and its signing algorithms |
| `iam.client-certificate.trust-header` (`TESSERA_TRUST_CLIENT_CERTIFICATE_HEADER`) with no fixed tenant | `tls_client_certificate_bound_access_tokens` |
| `iam.oidc.scopes-offered` (`TESSERA_SCOPES_OFFERED`) and a realm's declared catalogue | `scopes_supported` |
| `iam.oidc.jwks.cache-ttl-seconds` | The document's `max-age` |

## What a client must do

- Configure itself from discovery, and treat a value it does not find there as unsupported.
- Check `iss` in every authorization response against the issuer it expects (RFC 9207 §2.4), before using the `code`. Check `iss` in every token too.
- Re-fetch the document and the JWKS within their `max-age`, and do not pin a signing key.
