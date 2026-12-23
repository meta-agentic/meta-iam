# Changelog

All notable changes to Tessera are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning uses a `YY.MAJOR.MINOR`
scheme with one Greek-named release per named line.

## [Unreleased]

Accumulating toward the first release, `26.1.0 "Andromeda"`.

### Deployment gate (ADR-IAM-009 cut-over)
- **Hold this release until refresh binding ships**, or at the least until the migration that
  deletes every refresh family. The refresh grant does not read a client's sender constraint yet:
  it mints an unbound Bearer token for every client and records no event, so a binding holds only
  until the first refresh, and every family issued before the cut-over keeps minting.
- **A back-end-for-frontend on the code flow is shown sending DPoP proofs first.** Migration V20
  makes every confidential client not on mTLS `dpop`. The release does not ship until such a
  relying party is shown sending proofs against tessera, through its library's request-filter hook
  or equivalent, and runs as `dpop`; it is not declared `none` to get past the cut-over
  (ADR-IAM-009 open item 5).
- **Drain old instances before migrating.** An old instance with
  `iam.authflow.require-sender-constraint` off still mints Bearer tokens on every path, and
  `quarkus.flyway.migrate-at-start` runs V20 when the first new instance starts.

### Added
- **One audited, operator-only writer for a tenant's profile and a client's mode, audiences and
  revocation time (ADR-IAM-009 D5).** `iam.security.declaration-file` names a JSON declaration,
  applied at every startup as the administrative database role by the tenant-registration step.
  It writes only a tenant's profile and a client's `sender_constraint`, `user_audiences`,
  `resource_identifier` and `grants_valid_after`; a value the write path would refuse fails
  startup, and a revision lower than the highest applied writes nothing. Migration V21 adds
  `oauth_client.grants_valid_after` (a refresh family created before it is refused at refresh) and
  `security_history`, written by trigger on any change to those columns, raw SQL included, to which
  the application role has no privilege.
- **The operator's declaration creates clients (ADR-IAM-009 D5, "Creating a client").** A client
  entry in `iam.security.declaration-file` that states a registration (`auth_method`, `grants`,
  `scopes`, `audiences`, and `assertion_issuer` with `assertion_subject` for `workload_identity` or
  `jwks` for `private_key_jwt`) creates the client when it does not exist, in a registered tenant,
  through the same planner, refusals and revision rule as an update; the history trigger records the
  creation. No secret is ever declared: a secret field or a secret authentication method fails
  startup. A client that exists is never replaced: a registration value stated for it must equal
  the stored one. This registers one gateway client per tenant without raw SQL.
- **Scopes offered at three levels (ADR-IAM-010).** The installation's set
  (`TESSERA_SCOPES_OFFERED`, `iam.oidc.scopes-offered`; unset narrows nothing, a value that is not
  an RFC 6749 §3.3 scope token or a list without `openid` refuses to boot), a realm's scope
  catalogue, and the client's registration; a request's effective scopes are their intersection.
  Migration V22 adds `tenant.scopes`, the realm's catalogue, written only by the operator's
  declaration (a tenant entry's `"scopes": ["openid", ...]`, or `null` for none), under the same
  revision rule. A requested scope outside the effective set is `invalid_scope` at `/token`
  (RFC 6749 §5.2) and at `/authorize`, signed in or out (RFC 6749 §4.1.2.1), even when the client
  is registered for it; with no scope requested at `/token`, the client's registered scopes must
  lie within it too. The ID token releases no claim of a scope outside installation ∩ realm.
  Discovery's `scopes_supported` (RFC 8414 §2, OpenID Connect Discovery 1.0 §3) is the
  installation's set in multi-tenant mode and installation ∩ realm in single-tenant mode. A
  catalogue holds scope tokens and `openid` and lies within the installation's set; a client
  created outside installation ∩ realm, or a catalogue that would leave out a scope a client of the
  realm holds, fails startup. With neither level set (every installation after the upgrade),
  discovery publishes `openid profile email` and scopes are bounded by client registration alone,
  as before. V22 also extends the `security_history` trigger to a realm's catalogue and to every
  registration column a declaration writes (`client_type`, `auth_method`, `allowed_grants`,
  `allowed_scopes`, `user_scopes`, `audiences`, `jwks`, `assertion_issuer`, `assertion_subject`),
  never a secret.
- OAuth 2.0 Authorization Code flow with mandatory PKCE (S256): `/authorize` → `/token`.
- RFC 9068 JWT access tokens and OIDC ID tokens, signed with EdDSA (Ed25519).
- Rotating, single-use refresh tokens with family reuse-detection (RFC 9700 §4.14) and a
  `grant_type=refresh_token` grant.
- OIDC discovery (`/.well-known/openid-configuration`) and JWKS endpoints, generated from the
  enforced capability set.
- Signing-key lifecycle: `PENDING → ACTIVE → RETIRING → RETIRED` with publish-before-sign
  rotation.
- Confidential (Argon2id secret) and public (PKCE) client registry, with a registered
  `redirect_uri` exact-match allow-list enforced before any code is issued.
- Multi-tenant PostgreSQL persistence with fail-closed row-level security, resolved at a single
  ingress chokepoint.
- Edge security baseline: deny-by-default CORS, security headers, TLS redirect / HSTS.
- Ingress rate limiting on `/token` and `/authorize`, and a per-`(tenant, client)`
  credential-verification throttle, with Argon2id isolated on a dedicated worker pool.
- Tamper-evident per-tenant audit log with periodically signed checkpoints.
- Observability: Micrometer/Prometheus metrics, OpenTelemetry tracing, SmallRye Health.
- Hosted sign-in page (`GET`/`POST /signin`): `/authorize` with no session validates the client
  and redirect URI, parks the request and sends the browser there, so clients on any site sign in
  on tessera's own origin. Bound to the browser by a `SameSite=Lax` cookie, protected by a
  synchronizer token and Fetch Metadata, answered at most once, with its own
  Content-Security-Policy. Parked requests live in a shared Infinispan cache, or in process under
  `singlenode`.
- RP-initiated logout (`GET`/`POST /end_session`, advertised as `end_session_endpoint`): with a
  valid `id_token_hint` (this realm's, issued within the session lifetime) it ends the session the
  browser presents, clears the session cookie and revokes the client's refresh-token families for
  the user created up to the hint, then returns to a `post_logout_redirect_uri` registered for the
  client (exact match, `state` echoed). The session cookie is `SameSite=Strict`, so a relying
  party on another site does not end tessera's session this way; its refresh tokens are still
  revoked. ID tokens now always carry `realm_tenant` and `realm_baseline`. A missing or foreign hint, a hint for
  another user than the session's, or an unregistered redirect URI is a `400` that ends nothing
  and is never redirected. Kept outside the CORS policy, like `/authorize`.

- JWT client assertion authentication (RFC 7523 §2.2) at `/introspect` and `/revoke`: a
  `private_key_jwt` or workload-identity client authenticates there exactly as at `/token`, with
  `client_assertion_type` and `client_assertion` (`client_id` optional), through the same verifier,
  the same single-use `jti` store and the same request realm, so an assertion spent at one endpoint
  is refused at the others. An assertion together with a secret is `400 invalid_request`
  (RFC 6749 §2.3). Revocation still acts only on the refresh families issued to the authenticating
  client (RFC 7009 §2.1).
  `/introspect` and `/revoke` spend their `jti`s against a replay budget of their own,
  `iam.client-assertion.introspection-replay-cache-max-entries-per-client` (default `1000` per
  client, like `/token`'s `replay-cache-max-entries-per-client`; the per-realm and total caps apply
  to each budget apart), so introspection load, which a resource server's own callers drive, can
  fill only that budget and never refuses the same client at `/token`. A resource server that
  authenticates by assertion spends one `jti` per introspection call and should cache
  introspection results rather than introspect every request.

- **The UserInfo endpoint (OpenID Connect Core 1.0 §5.3), `GET` and `POST /userinfo`.** It
  answers `sub` and, under the granted `email` and `profile` scopes, `email`, `email_verified` and
  `name`, as JSON with `Cache-Control: no-store`. It is a protected resource with its own audience,
  `<issuer>/userinfo` (ADR-IAM-009 D3 consequence 5): a client that calls it registers that value
  in `oauth_client.user_audiences` and obtains a token naming it. The token is read from
  `Authorization: Bearer` (RFC 6750 §2.1), from the `access_token` parameter of a form `POST`
  (§2.2), or from `Authorization: DPoP` with a `DPoP` proof for the request that carries the
  token's hash in `ath` (RFC 9449 §7.1); a token in the query string, or in two places, is
  `400 invalid_request`. A DPoP-bound token is accepted only with its proof and a
  certificate-bound one only over its certificate. A token that is not valid, expired, for another
  resource or realm, of a client removed or whose grants were revoked since, or of a suspended
  tenant is `401 invalid_token`, a bad proof `401 invalid_dpop_proof`, and a token that was not
  issued for a person with `openid` (a `client_credentials` token) `403 insufficient_scope`, each
  in `WWW-Authenticate`; a request with no token is `401` with a challenge and no error code. The
  claims released are those of the granted scopes still within installation ∩ realm ∩ client at
  the time of the call, through the filter the ID token uses, so a scope narrowed away after the
  token was issued releases nothing. Discovery now advertises `userinfo_endpoint`, and the
  endpoint is rate limited per address like `/introspect` and `/revoke`.

### Changed
- **Discovery states every authentication method it verifies and every endpoint it serves.**
  `token_endpoint_auth_methods_supported` lists `none` while public clients are served (the
  `standard` profile); `revocation_endpoint` and `introspection_endpoint` are published with the
  methods each verifies and their assertion algorithms (RFC 8414 §2, whose default for an omitted
  revocation list is `client_secret_basic` alone), and `authorization_response_iss_parameter_supported`
  is `true`, since every authorization response already carries `iss` (RFC 9207).
- **`POST /authorize` with a form-encoded body**, answered exactly as the `GET` request is (OpenID
  Connect Core 1.0 §3.1.2.1), sign-in and consent hand-off included. A `POST` reads its parameters
  from the body only. The form post is a top-level navigation, not a CORS request, so a relying
  party sends it from a page on its own origin without being listed in `TESSERA_CORS_ORIGINS`; the
  response still carries no `Access-Control-*` header, a preflight to `/authorize` is still refused,
  a `POST` of any other media type is still checked, and the framing headers are kept. Its
  `client_id` is read from the form and spends the per-client bucket a `GET` with that `client_id`
  spends, beside the per-IP backstop; the body is bounded before it is read
  (`iam.ratelimit.authorize-form-max-bytes`, 8192 by default: larger is `413`, no declared length
  is `411`).
- **The default issuer names the default listener.** With `TESSERA_OIDC_ISSUER` unset the issuer
  is `http://localhost:` followed by `quarkus.http.port` (8090), where it was `http://localhost:8080`
  while the server listened on 8090.
- **Introspection answers per audience (ADR-IAM-009 D3).** An access token is active only to a
  caller whose `oauth_client.resource_identifier` is in its `aud`, or to the client it was issued
  to, and only if its `iss` is the realm's; a refresh token is active only to its own client, so a
  public client's refresh tokens are inactive to every caller. The active response now echoes
  `iss`, `aud`, `cnf` and the true `token_type` (`DPoP` or `Bearer`). Threat-model row 14 is
  pinned. **Part of the cut-over:** a resource server that introspects other clients' tokens needs
  its `resource_identifier` before this release is deployed.
- **Every access token carries its realm, and introspection compares it (ADR-IAM-003 D4b).** The
  authorization-code and refresh paths now stamp `realm_tenant` and `realm_baseline`, as
  `client_credentials` already did; the signer refuses an access token without them. `/introspect`
  reports a token whose realm claims are missing or name another tenant or baseline as inactive.
  Per ADR-IAM-009 D3 this ships with the cut-over, with no transition: an access token minted
  before it, without the claims, introspects as inactive for the rest of its minutes.
- **Per-resource access-token audience (ADR-IAM-009 D3, RFC 8707).** An access token issued for a
  person names one resource from the client's registered `user_audiences` in `aud`, never the
  issuer. `resource` is accepted at `/authorize` (narrows the grant) and at `/token` and on refresh
  (chooses one); an unregistered or ungranted resource, several candidates with none named, or an
  empty list is `invalid_target`. **Breaking, and part of the cut-over:** every client on the code
  flow needs `user_audiences` before this release is deployed; codes and sign-ins in flight are
  refused, and refresh tokens issued earlier mint nothing for a person. Migration V19 adds
  `oauth_client.user_audiences` (not null, empty), `oauth_client.resource_identifier` and
  `refresh_token_family.granted_resources` (both nullable).
- **A `client_credentials` token names exactly one audience (ADR-IAM-009 rule A1).** The client's
  registered `audiences` are the candidates, chosen by the same domain rule as the code grant
  (`ResourceIndicators.clientAudience`): at most one `resource`, which must be registered and is
  never the issuer; with none, the client's only audience. A client registered for several that
  names none, or a request naming two or more, is `400 invalid_target` and nothing is signed, where
  it used to get every registered or named audience in `aud`. A client with no registered audience
  is still `unauthorized_client`. **Breaking:** a client registered for several audiences must now
  send exactly one `resource` on every request. Operators find such clients by a multi-valued
  `oauth_client.audiences` (more than one whitespace-separated entry, for example
  `WHERE audiences ~ '\S\s+\S'`); have each send `resource`, or register it for the one API it
  calls.
- **A client's sender constraint is registration data (ADR-IAM-009 D1).** Each client is `dpop`,
  `mtls` or `none`, and one rule decides the binding on the authorization-code and
  `client_credentials` grants: a `dpop` client's token carries `cnf.jkt` and `token_type` `DPoP`
  (a confidential client's proof now binds on both grants), an `mtls` client's carries
  `cnf.x5t#S256` and is refused where the certificate is not believed, and `none` is refused for a
  public client, on `fapi2`, and unless `iam.security.allow-unbound-clients` is on. Refusals and
  unbound issuances on those two grants are logged and counted by reason, grant, tenant and client,
  with no token material. The refresh grant does not read the mode yet: it mints an unbound Bearer
  token for every client and records no event (ADR-IAM-009 D2 ships separately). Discovery advertises `tls_client_certificate_bound_access_tokens` only while the
  certificate header is believed. **Breaking, and part of the cut-over:**
  `iam.authflow.require-sender-constraint` is removed; migration V20 adds
  `oauth_client.sender_constraint` (not null), set to `mtls` for clients that authenticate by mTLS
  and `dpop` for all others, so confidential clients must send DPoP proofs; see the deployment gate
  above. First boot registers its client as `dpop` (`iam.bootstrap.client.sender-constraint`).

### Security
- Fail-closed startup: a production deployment refuses the well-known development master key.
- `/introspect` admits only an authenticated confidential client (RFC 7662 §4). A public client
  presenting its `client_id`, with or without a secret, now gets `401 invalid_client`, at the same
  cost as an unknown client, so the endpoint can no longer be used to probe tokens with a public
  identifier. A resource server that introspected as a public client must be registered as a
  confidential client and present its credential. `/revoke` is unchanged: a public client may
  still revoke the tokens issued to it (RFC 7009 §2.1).
- Keyless (workload-identity) clients: a trusted issuer configured with
  `enforce-single-use=true` must also set `require-jti=true`, or the server refuses to start.
  Single use is kept by `jti`, so a token without one was accepted again and again until it
  expired. A deployment that set the first switch alone must add the second.
- A workload-identity client's `assertion_issuer` and `assertion_subject` can no longer be
  registered empty or with leading or trailing white space (migration V12). Tokens carry them
  exactly, so such a client could never authenticate; the migration fails on an existing row
  that breaks the rule, naming it, instead of keeping a client that silently cannot sign in.

[Unreleased]: https://github.com/meta-agentic/meta-iam/commits/main
