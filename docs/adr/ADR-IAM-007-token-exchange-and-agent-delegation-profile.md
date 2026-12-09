# ADR-IAM-007 — The token exchange grant and the agent delegation profile: the actor is the key-authenticated client, every hop attenuates, every delegated token is bound and revocable, and no configuration state weakens security

| Field | Value |
|---|---|
| Status | **Accepted** |
| Date | 2026-10-29 |
| Ratified | 2026-10-30 |
| Relates to | [Agent delegation profile](../research/agent-delegation-profile.md) (the first design note), [Agent delegation decisions](../research/agent-delegation-decisions.md) (the second design note: intermediaries, hand-offs, revocation, actor identity and the configuration points), [Agentic IAM landscape, October 2026](../research/agentic-iam-landscape-2026-10.md) (sources), [ADR-IAM-003](ADR-IAM-003-tenant-tier-and-path-scoped-issuer.md) (realm namespace; D3 amended by this record), [ADR-IAM-004](ADR-IAM-004-end-user-session-and-consent.md) (consent), [ADR-IAM-006](ADR-IAM-006-standalone-provider-for-many-sites-and-agents.md) (agents are first-class clients), [threat model](../security/threat-model.md) rows 18 to 25 |

## Status log

The decisions D1 to D7 are unchanged by any line below, except as an accepted amendment states. An amendment marked Proposed is not in force.

| Date | Change |
|---|---|
| 2026-10-29 | Proposed. |
| 2026-10-30 | Accepted. |
| 2026-12-09 | [Amendment 1](#amendment-1-accepted--a-back-end-for-frontend-is-a-delegated-client-from-the-first-hop) proposed: a back-end-for-frontend that must call APIs with `act` naming itself is a delegated client from the first hop, with no token exchange; the comparison is [BFF delegation: two routes compared](../research/bff-delegation-route-comparison.md). Not in force. |
| 2026-12-09 | Amendment 1 revised after two independent reviews: its rules renamed M1 to M5 (ADR-IAM-009 has audience rules A1 and A2); the first-hop gate completed and its enforcement named; a type-level guard and no `client_credentials` for a marked client; the life cycle of a hop-1 family; key custody; the assurance levels moved from `act` to a top-level claim; two BFF threat rows and the declared residuals. Not in force. |
| 2026-12-09 | Amendment 1 accepted by the maintainers. Options 1 to 3 and open items 1, 2 and 5 stay open. Threat model rows 30 and 31 added, row 29 extended. |

---

## Background

An agent is software that does work for a person: it reads their files, calls an API, or asks another agent to do part of the job. Today tessera can give an agent a token in two ways. With `client_credentials` the agent acts for itself. With the authorization-code flow it acts for a signed-in person, but the token looks exactly like one the person's own app would hold. In neither case can the API that receives the token tell that an agent is acting, or for whom, and an agent that wants a helper to do part of the job can only hand over its own token.

The standard answer is the token exchange grant (RFC 8693). A client presents a token it holds and gets back a new one that names the person in `sub` and the agent that acts in an `act` claim. Each further hop adds an `act` layer, so the token shows the whole chain. RFC 8693 is a framework, not a policy: it does not say who may exchange what, how far a chain may grow, or whether the new token may be wider than the old one. Tessera has to supply those rules.

Tessera has so far refused token exchange. `GrantType` is a sealed interface whose permitted members are authorization code, client credentials and refresh token (`dom/client/grant/GrantType.java:19-20`). The sealing guards registration parsing (`pers/client/OAuthClientMapper.java:91-97`) and per-client grant checks, but `/token` dispatches on grant-type strings (`rest/TokenResource.java:63-66,119,173-175`), so a new branch there compiles without touching `GrantType`. D7 adds the guard that makes the compile-time claim true. The two design notes wrote the rules for exchange, and this record adopts them, so the exclusion can be lifted for this one grant and replaced by checks that enforce the rules.

**The maintainers' rule for every choice tessera offers:** a choice is configurable only if none of its states weakens security, and every configuration point declares its states and their consequences. Every state of every configuration point keeps the five-property security floor of the second design note: a key-authenticated actor, sender-constrained tokens, single use of hand-offs, client assertions and forwarded proofs across instances and realms, realm isolation, and a revocable chain. A state below the floor is not offered, however useful it would be for interoperability. Every decision below refers to this rule.

Path abbreviations as in the second design note: `api/` = `tessera-api/src/main/java/dev/tessera/iam/application/`, `dom/` = `tessera-domain/src/main/java/dev/tessera/iam/domain/`, `rest/` = `tessera-rest/src/main/java/dev/tessera/iam/adapter/rest/`, `pers/` = `tessera-persistence/src/main/java/dev/tessera/iam/adapter/persistence/`, `mig/` = `tessera-persistence/src/main/resources/db/migration/`, `props` = `tessera-server/src/main/resources/application.properties`. Code references are at `main` commit `fdabe13`; the second design note cites the same code at `09189b2`, before an unrelated change shifted some line numbers.

Facts the decisions rest on:
- A confidential client is registered with one of four methods (`ClientAuthMethod`): mTLS, `private_key_jwt`, a keyless workload-identity assertion (an RFC 7523 JWT that a trusted external issuer signs), or a client secret. Only the two assertion methods authenticate by key today. A client registered as mTLS still authenticates with its secret. The client certificate comes from the `X-Client-Certificate` header with no trust switch, and is read even in fixed-tenant mode, which `props:159-166` defines as having no header-asserting gateway (`rest/token/ClientCertificateThumbprint.java:33`; `rest/TokenResource.java:92,129,169`). It is only checked for presence and becomes the token's `cnf` whatever the method, so the header-derived `x5t#S256` is as untrusted as possession proof as it is as authentication. RFC 8705 §2 client authentication is not built.
- A client assertion is accepted only on `client_credentials`. The authorization-code grant at `/token` takes a secret or no client authentication, and `/revoke` and `/introspect` do not authenticate assertion clients at all. A `private_key_jwt` assertion's spent `jti` is keyed per realm while its `aud` is the one global issuer, so one assertion is accepted once per realm that registers the same id and key (`rest/token/AssertionReplayStore.java:61`; `rest/token/NimbusClientAssertionVerifier.java:131,194-195,240-241`). The verifier does not check the JWS `typ` (`:159-163`). A workload-identity token is reusable until `exp` unless its issuer enforces single use (`:186-196`). The replay stores are per instance.
- DPoP proofs are accepted only from public clients on the authorization-code grant (`api/TokenService.java:271-287`). The validator has no `ath` check and no nonce, compares `htu` by exact equality with one configured URL, and keys its replay map by `jti` alone, uncapped, pruned by a full scan per proof, per instance (`rest/token/NimbusDpopProofValidator.java:50,76-131,148-150`). `proofMaxAge` and `clockSkew` have no upper bound (`rest/config/DpopConfig.java:24-33`).
- With `iam.authflow.require-sender-constraint=false` a confidential non-mTLS client receives an unbound Bearer token (`api/TokenService.java:288-297`; `api/ClientCredentialsService.java:154-161`; default `true` at `props:192`). Access-token lifetimes have no upper bound (`api/TokenService.java:132,406-411`; `api/ClientCredentialsService.java:103-107`).
- A refresh-token family keeps one predecessor hash for replay detection (`dom/refresh/RefreshTokenFamily.java:49-62`); access tokens carry no family link. A refresh re-mints the access token without `cnf` and without scope (`api/RefreshService.java:275-292`).
- Authorization-code and refresh access tokens are RFC 9068 JWTs whose `aud` is the issuer. `client_credentials` already takes `resource`, and its tokens name the client's registered audiences, possibly several. `/authorize` takes no `resource` (`rest/AuthorizeResource.java:99-109`), and emits `iss` on its responses (`:196,199`) without advertising `authorization_response_iss_parameter_supported`. Nothing handles `dpop_jkt` or `dpop_bound_access_tokens`.
- Only `client_credentials` access tokens carry the realm claims (`realm_tenant`, `realm_baseline`). Keysets are per tenant and the issuer is one configured string on every mint path, so a signature does not tell two baselines of one tenant apart (ADR-IAM-003 D4b). A client identifier is unique only per `(tenant, baseline)` (`mig/V3__iam_core_entities.sql:55`).
- Introspection reports `token_type` `Bearer` and no `cnf` for every access token, treats a token without `exp` as active, and is open to any public client by `client_id` (`api/IntrospectService.java:72,113,116-117`; `api/ClientAuthentication.java:44-50`). `/revoke` acts only on owned refresh families (`api/RevokeService.java:77-99`).
- Consent is stored but never checked: `ConsentService.hasConsented` (`api/ConsentService.java:29-31`) has no caller in main code, and the authorization-code grant records whatever scopes the request names (`api/AuthorizationService.java:75`; `api/ClientRequestCheck.java:31-45`).
- No registration API exists. The only production creator makes `CLIENT_SECRET` clients (`pers/bootstrap/FirstBootProvisioner.java:150-170`), and the domain constructors do not relate method and grants (`dom/client/ConfidentialClient.java:73-107`, `dom/client/PublicClient.java:40-61`).
- No scheduled job removes expired rows from any table.
- Threat model rows 18 to 25 were written before the capability; each names the test that must exist before the row is pinned.

## Configuration points

**The rule.** Configuration points follow one rule, stated once here and referred to by D1, D2 and D5:
1. **Ordered states.** Each point's states are totally ordered from the default upwards. No state is below the floor.
2. **Deployment value and client value.** The operator sets a deployment minimum. A client registrant may set a stricter value for its own client. The effective value is the stricter of the two.
3. **Only the operator lowers.** A stored per-client value can be lowered only by the operator, as an audited security event. Lowering the deployment minimum does not lower clients whose stored value was set under the higher minimum. A client without a stored value follows the deployment minimum down as well as up, and lowering the minimum is itself an audited event.
4. **Chain monotonicity.** A hop's effective level is at least the effective level of the token it derives from. A delegation grant (set by the person or the operator) may carry a minimum. An exchange or redemption is refused with `invalid_client` when the actor cannot meet the highest of the deployment minimum, its own value, the parent hop's level and the grant minimum.
5. **The level travels in the token.** The effective level of each hop is stamped into its `act` object, so a resource server, which cannot read another client's registration, can require a minimum per tool, as it would use `acr` for a person.
6. **Fail at startup.** An unknown state name, or a value outside the declared bounds, fails startup; nothing is clamped silently. A state marked "later" is an unknown name until the change that implements it ships. A stored per-client value outside the declared states is refused when it is written and treated as `invalid_client` when it is used.
7. **Capability caps read the other way.** Where the stricter state is "off" (the intermediary), the point is an operator allow-list per registered client, not a minimum a client raises.

**`exchange.actor-proof`** (D1). Ordered `client-key` < `client-attested-key` < `attested-instance`.

| State | Behaviour | Protects | Costs | Who picks | Default |
|---|---|---|---|---|---|
| `client-key` | An `actor_token` is accepted only if it is the client's own assertion: the same JWT as `client_assertion`, or a separate self-assertion signed by a registered key, with `iss = sub = client_id`; both `jti`s are spent atomically. Any other `actor_token` is refused with `invalid_request`. A workload credential qualifies only with `cnf` (its proof required) or from an issuer that enforces single use and requires `jti`. A client assertion's `jti` is spent on every authenticated attempt, refused ones included. | The floor: one credential per actor, no second stealable credential, no unkeyed workload token. | Interoperable with actor-profile §6.4.1 clients. A copied assertion can still be used once, with the copier's DPoP key, if it is intercepted before tessera sees it. | Operator (deployment minimum) | **Yes** |
| `client-attested-key` | As `client-key`, and the client assertion, signed by the registered long-term key, carries `cnf.jkt` naming a per-instance or per-task DPoP key; the DPoP proof's key must have that thumbprint. The long-term key never signs DPoP proofs. The assertion must carry an explicit assertion `typ`. mTLS meets this state only when the certificate comes from TLS tessera terminates or an authenticated edge hop. | Closes the RFC 9449 §11.11 gap: a copied assertion is bound to a key the copier does not hold. Keeps the long-term key in its current custody (for example a KMS) and keeps instance and task keys separate. | Clients add one claim to their assertion. One thumbprint comparison and a `typ` check in tessera. | Operator raises the minimum; a client registrant raises its own client | No |
| `attested-instance` (later) | As `client-attested-key`, and the DPoP key is proved to be an attested instance key: attestation-based client authentication in combined mode, with an attester distinct from the instance, or a WIMSE workload credential whose `cnf` key signs the proof. | Adds which instance acted, for shared agent platforms; two independent proofs. | Waits for the drafts. | As above | No |

**`exchange.intermediary`** (D2). Ordered `off` (stricter) and `rebind-live-proof`; an operator allow-list per registered gateway.

| State | Behaviour | Protects | Costs | Who picks | Default |
|---|---|---|---|---|---|
| `off` | No intermediary exchange. Only same-actor exchange and hand-off redemption exist. | Everything; no laundering path. | Gateways that must call further APIs for the person cannot do so through tessera. | Operator, per gateway | **Yes** |
| `rebind-live-proof` | Presenter rebind under the conditions of D2. The output is bound to the gateway's key, depth plus one, no refresh token, rate-limited per gateway. | Removes laundering of harvested tokens: a token whose caller is no longer sending requests yields no fresh proof and cannot be exchanged. Tessera re-establishes the input's binding itself. | Gateways forward one header value and follow the resource-server guide: a shared DPoP `jti` store and a server `nonce` (RFC 9449 §8), never logging the forwarded proof. Generic RFC 8693 intermediaries that do not forward the proof cannot use this path. | Operator, per gateway | No |

**`handoff.redeemer-binding`** (D5). Ordered `client` < `client-and-key` < `attested-instance-key`.

| State | Behaviour | Protects | Costs | Who picks | Default |
|---|---|---|---|---|---|
| `client` | Redemption requires `may_act` to name the key-authenticated redeemer, single use and the 60-second lifetime; the output is bound to the key the redeemer demonstrates (actor-profile §6.5). A parent may raise a single hand-off to `client-and-key` by supplying a redeemer key statement. | The floor: the hand-off is a one-time artefact bound to a key-authenticated client, like a confidential client's authorization code. | Interoperable with the draft. A shared sub-agent service running many tasks can redeem one task's hand-off in another. | Redeemer's registrant; operator minimum | **Yes** |
| `client-and-key` | The parent forwards a redeemer key statement signed by the sub-agent's registered key: `iss = sub =` the sub-agent's `client_id`, `aud` = the issuer of the realm it is minted in: today the one configured issuer, `iam.oidc.issuer`, which is the only audience the assertion verifier accepts; once the per-realm issuer ships (ADR-IAM-003 D3), `base/realms/<opaque id>` for that `(tenant, baseline)` in multi-tenant mode and `base` in single-tenant mode, never another realm's issuer, `cnf.jkt`, a task nonce, `exp` at most 60 seconds, and its own explicit `typ`. Tessera verifies it when minting the hand-off, refuses one that does not name the `may_act` client, and spends the nonce. Redemption requires client authentication and a DPoP proof for that `jkt`; equality is checked, never copied; the output is bound to that key. Tessera never applies the actor-profile draft's §13.3 rebind over a bound hand-off. | Stops task T2 of a shared sub-agent service from redeeming task T1's hand-off, and stops a parent substituting its own key (refused at minting). Holds per task only if the sub-agent uses a distinct DPoP key per task, which is declared. | Parent and sub-agent pass the statement in the request that asks the sub-agent to work; no standard field exists. | Redeemer's registrant raises; operator raises the minimum; a parent or grant minimum overrides a lower redeemer value | No |
| `attested-instance-key` (later) | As `client-and-key`, with the key proved to be an attested instance key (`exchange.actor-proof` `attested-instance`). | Instance-level assurance. | Waits for the drafts. | As above | No |

**Existing configuration points that must be bounded before the exchange grant can be enabled.** The rule applies to every configuration point, not only the new ones:
- Access-token lifetimes have no upper bound (`api/TokenService.java:132,406-411`; `api/ClientCredentialsService.java:103-107`).
- `iam.authflow.require-sender-constraint=false` issues unbound Bearer tokens (`props:192`); restricted by D5.
- `iam.subject.trust-header=true` trusts `X-Subject-Id` verbatim (`props:208-216`).
- Multi-tenant mode trusts `X-Tenant-Id` verbatim (`rest/tenancy/TenantResolutionFilter.java:84-88`); the per-realm issuer track is the answer.
- Workload issuers may be configured with single use and `jti` off (`rest/token/NimbusClientAssertionVerifier.java:186-196`); excluded from the exchange by D1.
- DPoP `proofMaxAge` and `clockSkew` have no upper bound (`rest/config/DpopConfig.java:24-33`).
- `X-Client-Certificate` has no trust switch at all (`rest/token/ClientCertificateThumbprint.java:33`).

## D1 — The actor is the key-authenticated client; tessera issues no separate actor token

**Decision.** The actor of an exchange is the client that authenticates the request at `/token`, and it must authenticate with a key: `private_key_jwt`, or a workload credential that carries a key (`cnf`) or comes from an issuer that enforces single use with a `jti`. mTLS qualifies only once RFC 8705 §2 authentication is real client authentication over TLS that tessera terminates or an authenticated edge hop. A client secret is not accepted for this grant, and a public client cannot use it. Tessera never issues a separate actor token to an intermediary (the maintainers' decision, 2026-10-29). What a client may send as `actor_token` is the configuration point `exchange.actor-proof` (above): in its default state `client-key`, only the client's own assertion, with both `jti`s spent atomically, and any other `actor_token` is refused with `invalid_request`. In every state the assertion verifier refuses a JWT whose `typ` is `dpop+jwt`, the hand-off `typ` or the redeemer-key-statement `typ`; the redeemer key statement carries its own explicit `typ`, and its verifier accepts no other. A client assertion is single use across instances and realms: the `private_key_jwt` spent set is global, keyed by the registered key's thumbprint and the `jti`, and the `jti` is spent on every authenticated attempt, refused ones included. Authenticating as a client is never by itself a right to act for someone: that right comes from a delegation basis (D4).

**Errors.** `invalid_client` when authentication fails or the chain level cannot be met; `invalid_dpop_proof` when the proof's key does not match; `invalid_request` for a malformed or foreign `actor_token`. The assertion `jti` is already spent when `invalid_dpop_proof` is returned, so the distinct error tells an interceptor nothing it can reuse.

**Consequences.**
1. One credential per actor. A client cannot present a credential it was lent, which is the copied-credential case this profile exists to rule out (threat model row 24).
2. An MCP gateway acting as a resource server, or any other intermediary, is a confidential client that authenticates by key like any other actor. Whether and how it may exchange a token it received is the intermediary rule of D2.
3. The hand-off token of D2 is not an actor token. It is a one-time grant artefact that one named client may redeem once, and its redeemer is still identified by its own authentication.

**Why.** An actor token issued to the intermediary is a second credential to steal and lets the actor's identity travel separately from the key that proves it. Accepting the client's own assertion as `actor_token` is not issuing one, and it keeps conformance with actor-profile §6.4.1. DPoP is bound to client authentication only by sharing the TLS tunnel (RFC 9449 §11.11), so a copied assertion can be paired with a DPoP key the client never held; `client-attested-key` closes that gap by naming the DPoP key in the assertion. Using the long-term client key as the DPoP key was dropped: it moves the long-term key into every resource-server request, turns a DPoP key leak into identity compromise, removes instance and task separation, and makes rotation strand live tokens.

## D2 — How a chain is built

**Decision.** Every token tessera mints for an agent acting for someone carries the person (or, for an autonomous chain, the root client) in `sub` and the acting chain in nested `act` objects. An autonomous chain starts from an autonomous root (the maintainers' decision, 2026-10-30): a `client_credentials` token minted for a registered agent client under an operator-configured grant (D4) and recorded in lineage (D6). The root carries no `act`; every token derived from it does. Each `act` object names its actor by `iss` and `sub`, where `act.iss` is, from the first delegated token, the realm's issuer URL that ADR-IAM-003 D3 will make the token issuer, `base/realms/<opaque id>`, with one opaque id per `(tenant, baseline)`. Actors are compared by the pair `(act.iss, act.sub)` everywhere: cycle check, `may_act` reconciliation, chain monotonicity and resource-server allow-lists. A chain whose actors span realms is refused. Each `act` object also carries the hop's effective levels (`exchange.actor-proof`, `handoff.redeemer-binding`). The token's own `iss` stays global until the per-realm issuer ships on its own track; actor identifiers, stored grants and allow-lists do not change when it does. Tessera builds `act` itself and never copies an inbound one. The outermost `act` is the current presenter and equals `client_id`; inner `act` objects are a record, not an input to access decisions (RFC 8693 §4.1). The exchange grant has no impersonation output: no request produces a token without `act`.

The chain grows in three ways, as the design notes describe. The first hop is the authorization-code flow for a client registered as an agent, whose token already carries `act`. An actor exchanges its own token for another resource inside its grant. And an actor hands a narrower right to a named sub-agent in two steps, through a hand-off token. The hand-off is a JWT assertion grant in the actor-profile §4.1 shape, typed `urn:ietf:params:oauth:token-type:jwt` with its own explicit `typ`: `aud` is the issuer of the realm it is minted in: today the one configured issuer, `iam.oidc.issuer`, which is the only audience the assertion verifier accepts; once the per-realm issuer ships (ADR-IAM-003 D3), `base/realms/<opaque id>` for that `(tenant, baseline)` in multi-tenant mode and `base` in single-tenant mode, never another realm's issuer (not the token endpoint, matching tessera's issuer-only assertion audience, `rest/token/NimbusClientAssertionVerifier.java:76-81`); `sub` is the person; `act` is the parent's chain; `may_act` names the sub-agent by `(iss, sub)`; it carries the permitted resource set; its `jti` is single use, consumed in the lineage store across nodes; it lives at most 60 seconds.

Who may present a subject token:
- **Same-actor exchange.** The authenticated client equals the subject token's outermost `act.sub` (for an autonomous root, which carries no `act`, its `client_id`), and the request carries the proof for the subject token's `cnf`. The output is bound to the key of the proof that matched the subject token's `cnf`, never to a second proof in the request.
- **Hand-off redemption.** The hand-off token's `may_act` names the authenticated client, under `handoff.redeemer-binding` (D5).
- **An intermediary exchanging a token it received** (an MCP server or gateway acting as a resource server, whose subject token's `aud` is itself): the configuration point `exchange.intermediary`, an operator allow-list per registered gateway, default `off`, which is the stricter state. In `rebind-live-proof` the presenter rebind is accepted only when all of these hold:
  1. The gateway authenticates by key (`exchange.actor-proof` applies).
  2. The subject token's single `aud` equals the gateway's operator-set registered resource identifier.
  3. The requested resource is in the downstream set the gateway declared at registration and the grant names (shown at consent).
  4. The caller's DPoP proof is forwarded as the profile parameter `subject_token_proof`, with `ath` equal to the hash of the exact subject token, a key whose thumbprint equals the subject token's `cnf.jkt`, `htu` equal to the registered resource or having it as prefix on a path-segment boundary after RFC 9449 normalisation, and an age of at most 60 seconds from `iat` under a ceiling fixed at startup.
  5. The proof's `jti` is spent in a shared, capped store keyed by `(realm, jkt, htu, jti)`, separate from token-endpoint proofs, atomically with the lineage record and also on refusal; at most one exchange per `(proof jti, resource)`.
  6. The subject token is active in lineage, and an mTLS-bound subject token is refused.

  The output is bound to the gateway's key, depth plus one, with no refresh token, rate-limited per gateway.

**Who may start a hand-off (fixed rule).** Only a key-authenticated actor may start a hand-off. DPoP is "not a client authentication method" (RFC 9449 §1): a public agent's key proves session continuity, not which registered client it is. A public agent reaches delegation in one of two ways. Later, attestation-based client authentication makes it a key-authenticated client. Today, the person delegates to the sub-agent directly: the sub-agent runs its own authorization-code flow, and the result is a child grant inside the parent's grant, naming the parent, with resources and scopes that are subsets of the parent's, counted in the parent's depth, and cascading when the parent's grant is withdrawn. The consent screen names the requesting parent and the limit.

**Declared residual of `rebind-live-proof`.** While compromised, a gateway can obtain one downstream token per declared resource, at the subject token's full scope, for each user connected to it, renewed with each new inbound token, and it can solicit requests from connected clients to get fresh proofs. MCP uses one endpoint URL for every tool, so `htu` carries no per-tool intent. Tokens of callers no longer sending requests are safe. This equals what an honest gateway is allowed to do, which is inherent in naming it in the grant.

**Consequences.**
1. A subject token is accepted only if tessera issued it, it is active, it is an access token (`typ=at+jwt`) or a hand-off token, and it belongs to the realm of the request, compared on the token's realm claims against `(tenant, baseline)`; a token without them is refused. It must also be recorded in lineage (a hop-1 agent token, an autonomous root, an exchanged token or a hand-off token): a token without `act` that is not recorded is never a subject token. ADR-IAM-003 D4b stamping of the realm claims on every mint path, and the realm-registry slice that mints one opaque id per `(tenant, baseline)`, are prerequisites. A token from another issuer is refused; cross-domain chains wait for identity chaining.
2. A sub-agent never receives its parent's token.
3. A resource server authorizes the pair of `sub` and the outermost `act.sub` within the token's realm, never `sub` alone when `act` is present (first design note, D5).
4. No path issues a Bearer refresh: in any agent, `act` or subject-token path, refresh re-emits `act`, a persisted and continuity-checked `cnf`, the scope and the realm claims, or no refresh token is issued. An unbound subject token is refused with `invalid_grant`.
5. A sub-agent whose parent is a public agent is reached through a child grant, never through an unlinked grant of its own.

## D3 — Attenuation at every hop

**Decision.** Tessera enforces, at every exchange, the rules below. A request that breaks one is refused; the client learns which rule from the error code only, never the content of the subject token.

| Rule | Check | Error |
|---|---|---|
| Scope only narrows | requested scope ⊆ the subject token's scope, by exact string; no scope hierarchy is expanded | `invalid_scope` |
| Audience only narrows | requested resource ∈ the subject token's permitted resource set (recorded in lineage) ∩ the grant's resources ∩ the actor's registered audiences | `invalid_target` |
| One audience | each delegated token names exactly one resource: tessera's rule, not RFC 8707's | `invalid_target` |
| Fine-grained rights only narrow | `authorization_details` (RFC 9396) accepted only when every entry equals or is an exact subset of one in the subject token | `invalid_authorization_details` |
| Expiry never extends | `exp` ≤ the subject token's `exp` and ≤ the grant's expiry; at most 5 minutes from depth 2 on | issued shorter, never longer |
| Depth is capped | the new depth (the number of `act` layers) ≤ the lower of the deployment ceiling and the grant's limit; the ceiling is configurable up to **4**, default **2** (agent, sub-agent) | `invalid_request` |
| No cycles | on a hand-off, the new actor's `(iss, sub)` is neither the subject nor any `act` pair in the chain | `invalid_request` |
| Fan-out is capped | live children per parent `jti` and per grant stay under their caps | `invalid_request` |
| Rate | exchanges are rate-limited per (grant, actor) and per gateway | `invalid_request` |
| Chain level | the actor meets the highest of the deployment minimum, its own value, the parent hop's level and the grant minimum | `invalid_client` |
| No refresh token | an exchange never returns a refresh token; the actor exchanges again from its upstream token | — |
| Delegation basis | a grant naming the actor, or a hand-off token whose `may_act` names it (D4) | `access_denied` |

**Consequences.**
1. A deployment ceiling above 4 is a configuration error that fails startup, not a value that is clamped silently.
2. Because an exchanged token never comes with a refresh token, a chain cannot outlive its root's refresh family and grant, or for an autonomous root its `exp` and its operator grant: when the root's refresh family is revoked or the grant expires, every hop below has to stop. This holds only because each lineage row records the refresh family id of its root (D6); access tokens carry no family link today.
3. The target of an exchange is named by `resource`. The RFC 8693 `audience` parameter is accepted only on a hand-off, where it names the next actor.

## D4 — The delegation basis is a grant the person gave

**Decision.** A delegated token is issued only on a delegation basis: a standing delegation grant, or a per-task approval. The standing grant extends ADR-IAM-004's `(user, client)` consent with the resources, the scopes, the sub-agents the agent may hand off to (an explicit list; "any agent" is not offered), the maximum depth, an expiry (default 30 days, never open-ended), the downstream resources of any intermediary it names (shown at consent), and an optional minimum level per configuration point. A child grant (D2) references its parent grant, stays inside it and cascades with it. Changing any dimension asks again. Scopes that a resource server or operator marks as per-task are never covered by a standing grant and are approved per task with `authorization_details`. An agent acting for itself may hand off only under a grant an operator configured with the same dimensions; an autonomous root (D2) is minted only under such a grant.

**Consequences.**
1. The consent schema grows by those dimensions; this is the agent-registration and delegation-grant work of the design notes.
2. Withdrawing a grant refuses new exchanges for that `(subject, actor)` pair at once, and deactivates its child grants and every recorded token under them (D6).
3. Consent enforcement and a per-client scope allow-list on the authorization-code grant are prerequisites: the basis this decision extends is not checked today.

## D5 — Every delegated token is bound; no bearer state exists for delegation

**Decision.** Every access token issued to a client registered as an agent, every token carrying `act`, and every subject token of an exchange is sender-constrained (RFC 9700 §2.2.1): it carries `cnf`, the DPoP key thumbprint (`cnf.jkt`, RFC 9449) or, once the certificate trust switch is on, the client certificate thumbprint (`cnf["x5t#S256"]`, RFC 8705) of the hop that presents it. A header-derived `x5t#S256` is not possession proof until that switch is on. The exchange request itself must carry the matching proof for the subject token. Concretely:
- `require-sender-constraint=false` is not available to clients registered as agents, to any token carrying `act`, or to any subject token; startup refuses `false` while the exchange grant is enabled.
- A refreshed token in these paths is never Bearer: refresh keeps the `cnf` persisted with its family and checked for continuity, the scope and the realm, or no refresh token is issued (D2).
- Tessera mints a token carrying `act` for a resource only if that resource is registered as verifying sender constraint (the counterpart of RFC 9728's `dpop_bound_access_tokens_required`).

The bound paths are widened so that the cost falls without weakening anything: `dpop_jkt` at `/authorize` (RFC 9449 §10), declared with its caveat that the protection holds only with a unique DPoP key per authorization request; the `dpop_bound_access_tokens` client metadata (RFC 9449 §5.2) honoured at registration; `private_key_jwt` on the authorization-code grant, so a server-hosted MCP client can be confidential; `resource` at `/authorize`, the RFC 9207 `authorization_response_iss_parameter_supported` flag, and `revocation_endpoint` and `introspection_endpoint` metadata; a DPoP verifier with conformance vectors in the resource-server guide; and a documented local bridge pattern, in which a stock stdio MCP client talks to a local bridge that performs OAuth and DPoP and keeps the key.

**The hand-off token** has its own `typ` (not `at+jwt`), introspects as inactive and is refused by every resource server (RFC 9068 §4). It is a one-time grant artefact bound to a key-authenticated client, as RFC 6749 binds a confidential client's code to its authentication; how tightly it is bound to the redeemer's key is the configuration point `handoff.redeemer-binding` (above), chosen by the redeemer's registrant: `client` by default, `client-and-key` with a signed redeemer key statement whose key is checked for equality and never copied, and `attested-instance-key` later. Tessera never applies the actor-profile draft's §13.3 rebind over a bound hand-off. The per-task protection of `client-and-key` holds only if the sub-agent uses a distinct DPoP key per task, which is declared.

**Consequences.**
1. A token stolen from one hop is useless to another hop or a thief (threat model row 23).
2. DPoP for confidential clients, `dpop_jkt` and `dpop_bound_access_tokens` are prerequisites.
3. A resource server checks proof of possession against the top-level `cnf` only, refuses a token that has `act` but no `cnf`, and refuses a token with `cnf` presented as `Bearer`; the resource-server guide requires both. Introspection reports `cnf` and the true `token_type`.
4. **Declared consequence for MCP.** MCP hosts that enable the TypeScript SDK's client DPoP support (2.1.0 and later, opt-in) connect; other stock MCP clients connect only through the bridge pattern or as confidential clients. Revisit when MCP's DPoP profile (SEP 1932, with ext-auth pull request 33) is merged or the Python SDK ships client DPoP. When Client ID Metadata Documents are added later, a client's `jwks_uri` and web domain become a trust anchor for actor identity, and threat row 17 (SSRF) reopens; both are declared with that change.

## D6 — Revocation through lineage

**Decision.** The lineage store records every token tessera mints that carries `act`, hop-1 agent tokens included, every autonomous root (D2), and every hand-off token: its `jti`, its parent's `jti`, its root's `jti`, its delegation grant, its root's refresh family id, its actor, its permitted resource set, its effective levels, its expiry, and when it was revoked or consumed. The active check of an exchange and of introspection fails closed for recorded tokens: a miss or a store error is inactive. Unrecorded tokens without `act` keep signature, `exp` and realm checks (ADR-IAM-003 D4) and are never subject tokens; recording every access token is a later, separate decision.

Who may revoke: a delegated token and its subtree may be revoked by the subject, the root client, any ancestor actor in its chain, and its own holder; nobody else. Withdrawing a grant deactivates every token issued under it, including child grants. Disabling a client deactivates every recorded token whose chain contains it and refuses its exchanges. These are documented as tessera extensions of RFC 7009, whose §2.1 lets only the client a token was issued to revoke it. Cascade is by grant id and by a per-root epoch, each one indexed update, with caps on live children per parent `jti` and per grant and per-tenant quotas, so the store cannot be made a denial-of-service lever. A scheduled cleanup removes expired rows. `/revoke` and `/introspect` accept client-assertion authentication, since D1's actors authenticate only that way. Revoking a link does not stop re-issuance from an upstream refresh family: only withdrawing the grant, revoking the family or disabling the client does.

**Rollout (the maintainers' decision, 2026-10-29).** The single-hop token exchange grant stays disabled until the lineage store, store-backed introspection and client-assertion authentication at `/revoke` and `/introspect` have shipped, and until the existing configuration points above are bounded: lifetime caps, DPoP age and skew caps, the certificate trust switch, and the closure of `require-sender-constraint=false`. These are hard prerequisites, not follow-ups: there is no window in which tessera has issued a delegated token that cannot be revoked.

**Consequences.**
1. A resource server that validates the JWT locally sees a revocation only at expiry: at most 5 minutes from depth 2, and at most the hop-1 lifetime cap, whose value is declared with the cap. That is why delegated tokens are short-lived (D3) and why an operation whose effect cannot be undone introspects the token instead.
2. Introspection reports `act`, `aud`, `iss` and `cnf` (option 2 of the threat model's open `iss`/`aud` decision, taken for delegated tokens), and introspection of recorded tokens is limited to authenticated confidential clients.
3. Fail-closed means a lineage-store outage stops delegation and the introspection of recorded tokens.
4. The second design note's "Declared residuals" also apply to this record, among them four that no rule here closes: a confused deputy steered by prompt injection, a cross-user mix-up inside a multi-user agent, co-located factors on one host, and gateway-side replay of forwarded proofs.

## D7 — The compile-time exclusion is lifted for token exchange only, and the profile's checks replace it

**Decision.** `GrantType` gains a `TokenExchange` member (`urn:ietf:params:oauth:grant-type:token-exchange`) in the change that implements the single-hop grant, not before. Implicit, ROPC and device code stay excluded at compile time. What the exclusion is meant to guarantee (no code path can mint a token through exchange) is replaced by these guards, each pinned by a test:

0. **Dispatch through the type.** `/token` dispatches through a `GrantType` parse with an exhaustive switch, or an architecture rule forbids grant-type literals outside the domain. Without it the compile-time claim is false today.
1. **Registration.** Only a confidential client whose authentication method is `private_key_jwt` or workload identity may be registered with the token exchange grant (mTLS once RFC 8705 §2 authentication is built, D1). A public client or a client-secret client is refused by a new domain invariant on `ConfidentialClient` plus a database `CHECK`, and a registration surface has to be built, since none exists. A client registered for the exchange must meet `exchange.actor-proof` at its effective level, and a workload client qualifies only with `cnf` or with enforced single use and `jti`.
2. **Off by default.** The grant is disabled by deployment configuration until enabled, and then only for the clients registered with it. It cannot be enabled before D6's prerequisites have shipped (D6, Rollout).
3. **No impersonation by type.** The domain type for an exchanged token cannot be constructed without a non-empty actor chain and a `cnf`, so the "token without `act`" and "unbound delegated token" outputs do not exist. The exchange handler reaches the signer only through that type, which a new architecture test pins (no rule constrains `TokenSignerPort` callers today), and a response-level test checks that every exchanged token has `act` and `cnf`.
4. **One policy.** The D1 and D3 checks live in one domain policy that the exchange handler cannot bypass, and each rule has a refusal test.
5. **Threat rows before release.** Rows 18 to 21 and 24, and the binding half of row 23 (`unboundDelegatedTokenIsNeverIssued`), move from deferred to pinned in the same change that adds the member. Row 22 and the hand-off half of row 23 (`handoffTokenIsRedeemableOnceByTheNamedActorOnly`) follow with the hand-off change. Row 25 is pinned by the lineage change, which ships before the grant can be enabled (D6, Rollout). The new rules add these refusal tests: a live proof for another token under the same key; an `htu` on a sibling path; a forwarded proof replayed across nodes; a hand-off redeemed with a proof for a key other than the statement's `jkt`; a redeemer key statement naming another client, refused at minting; a chain level below the parent's; a stored level lowered by a non-operator; startup with an unknown state or an out-of-bounds value. `GrantTypeTest` keeps its exhaustive switch with no `default`, now over four members, and the package documentation and `GrantType` Javadoc name only the three excluded grants.

**Prerequisites.** Before the grant can be enabled, these must have shipped (D6, Rollout): the lineage store, lineage-backed revocation and introspection, client-assertion authentication at `/revoke` and `/introspect`, and the bounded existing configuration points. The facts above also leave these to build before or with the grant: consent enforcement and per-client scope allow-lists on the authorization-code grant; the realm claims on every mint path (ADR-IAM-003 D4b); the realm-registry slice that mints one opaque id per `(tenant, baseline)`; the global `private_key_jwt` spent set; shared, capped replay stores for assertions, DPoP proofs and forwarded proofs; `private_key_jwt` and DPoP for confidential clients on the authorization-code grant; `resource` at `/authorize`; `dpop_jkt` and `dpop_bound_access_tokens`; the resource registration attributes (resource identifier, "verifies sender constraint", declared downstream set); a refresh path that keeps `act`, `cnf`, scope and realm (D2); and RFC 8705 §2 authentication before mTLS qualifies (D1). The second design note orders this work.

**Why.** The exclusion was meant to guarantee that a dangerous flow could not appear by accident. Lifting it on purpose, together with type-level and tested guards and a dispatch that actually goes through the type, gives that guarantee for the flow tessera now wants: an exchange can only ever produce an attenuated, bound, delegated, revocable token.

## Rejected alternatives

- **Keep token exchange excluded.** Agents keep passing their own tokens to helpers, and resource servers keep seeing agents as the person.
- **Impersonation tokens (no `act`).** The resource server cannot tell an agent acted.
- **An actor token issued to an intermediary.** A second credential to steal, and a client could present one that is not its own (D1). This differs from accepting the client's own assertion as `actor_token`, which `client-key` allows.
- **Accepting a client secret for the exchange.** A shared secret is the weakest method: whoever copied it can present it, which is the borrowed-credential case D1 rules out.
- **Passing the parent's token to the sub-agent.** The copied credential, which the sub-agent cannot prove possession of anyway.
- **Transaction tokens for agent chains.** Bearer tokens for a whole trust domain, not replay resistant; for propagation inside one call graph only.
- **Re-signing every hop with the chain in an HTTP field.** Not an OAuth token format, no revocation, and a second verifier for every resource server.
- **Deriving delegation from `client_id` or `azp`.** A token issued to a client says nothing about whose authority it uses.
- **Plain rebind for intermediaries (no caller proof).** It accepts the input's sender constraint on the gateway's word, and a compromised gateway could launder every harvested unexpired token; its residual is strictly larger than `rebind-live-proof`'s.
- **Bearer tokens at hop 1, in any form** (short-lived, single-audience, non-exchangeable, or with session, IP or user-agent checks). Below the floor (RFC 9700 §2.2.1): a stolen token is usable by anyone, and it is the subject token an intermediary would exchange.
- **Refusing every `actor_token`.** No stronger than `client-key`, and it breaks actor-profile conformance and clients that send their own assertion as `actor_token`.
- **DPoP key equal to the long-term client key.** Moves the long-term key into every resource-server request and turns a DPoP key leak into identity compromise (D1, Why).
- **A bearer access token as `actor_token`.** A second, stealable credential.
- **An `actor_token` naming a principal other than the authenticated client.** The actor would not be key-authenticated.
- **A keyless, reusable workload token as actor credential.** It proves possession of nothing.
- **A bare parent-supplied `jkt` for the redeemer key.** A parent could substitute its own key; the signed redeemer key statement replaces it.
- **A public (DPoP-only) agent starting a hand-off.** DPoP is not client authentication.
- **The person delegating to a sub-agent through an unlinked grant.** No cascade, no attenuation, and a consent-phishing channel; replaced by the child grant.
- **Hand-off audience = the token endpoint.** Conflicts with tessera's issuer-only assertion audience, adopted after the 2025 audience-injection disclosure.
- **Revocation by the issued-to client only (RFC 7009 literal).** A parent could not contain a rogue sub-agent.
- **`act.iss` = the global issuer.** Every actor identifier, grant and allow-list would change when the per-realm issuer ships.
- **One namespace per tenant with the baseline as a claim.** Signatures cannot separate baselines of one tenant.

## Open items

- **The hand-off token type**: decided, `urn:ietf:params:oauth:token-type:jwt` with its own explicit `typ` (D2). Its RFC 8693 §3 registry entry is quoted from actor-profile §6.6.1 and is to be confirmed in the hand-off change.
- **The `actor_unauthorized` error code**: decided. Tessera's token endpoint does not emit it; an exchange without a delegation basis is `access_denied` (D3). For resource servers, the validation guide says to answer `403` without that code until it is registered, and the code is adopted when it is.
- **`sub_profile` on `act` objects** (whether an actor is an agent, a person or a service): decided not in the first version; reopened if the actor-profile draft is adopted.
- **An intermediary exchanging a token it received**: decided, the configuration point `exchange.intermediary` (D2).
- **The consent page design**: assigned to the agent-registration and delegation-grant work. It builds on the hosted sign-in page of ADR-IAM-006 D2 and names the agent, every listed sub-agent, the downstream resources of any intermediary the grant names and, for a child grant, the requesting parent and the limit. The account page that lists and withdraws grants is assigned to the lineage and cascading-revocation work.
- **To confirm against the published texts in the implementing changes**: the RFC 9728 member name for a resource that verifies sender constraint, and the explicit assertion `typ` value from the RFC 7523 update.
- **Recording every access token in lineage**: a later decision (D6).
- **The `attested-instance` and `attested-instance-key` states**: after attestation-based client authentication is published.

---

## Amendment 1 (Accepted) — a back-end-for-frontend is a delegated client from the first hop

| Field | Value |
|---|---|
| Status | **Accepted** (2026-12-09). Proposed and revised the same day after two independent reviews and two verify passes. D1 to D7 above stand as accepted, except where M5 amends D2's wording and configuration rule 5. Options 1 to 3 and open items 1, 2 and 5 stay open. |
| Date | 2026-12-09 |
| Relates to | [BFF delegation: two routes compared](../research/bff-delegation-route-comparison.md) (the comparison, sources, code references and size), [ADR-IAM-009](ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D1 to D5 (binding, refresh, audience, the operator's declaration), [ADR-IAM-010](ADR-IAM-010-security-floor-and-tenant-profiles.md) D5 (rotation by profile), [ADR-IAM-004](ADR-IAM-004-end-user-session-and-consent.md) D1 (consent for every client), [ADR-IAM-011](ADR-IAM-011-realm-chosen-by-issuer-url.md) D2 (the realm's opaque id) |

The rules of this amendment are numbered M1 to M5, so that they are not confused with ADR-IAM-009's audience rules A1 and A2, which they use.

### Background

A back-end-for-frontend (BFF) is the server half of a browser application: it signs the user in with the authorization-code flow as a confidential client, keeps the tokens, and forwards the browser's calls to APIs with a token attached (RFC 10017, BCP 212, §6.1). Some deployments want each such call to carry a token whose `sub` is the user and whose `act` is the BFF, for one API, so that the API authorizes the pair rather than the user alone.

As accepted, this record gives a BFF registered as an ordinary client no way to that token. Its sign-in token has no `act`, and D2 consequence 1 says that a token without `act` that is not recorded in lineage is never a subject token, so it cannot be exchanged. D2 does describe another way in: "the authorization-code flow for a client registered as an agent, whose token already carries `act`".

The comparison weighed two routes: the BFF registered as an agent, so its tokens carry `act` from the first hop and a refresh naming one `resource` gives a token for one API (route A); or a change to D2 that lets a BFF exchange its own sign-in token, which has no `act` (route B). It recommends route A. Route A needs no change to the exchange rules, but a client that only ever works at the first hop needs rules the accepted text leaves implicit or does not have. This amendment states them.

Code references are at `main` commit `648cd97`, with the path abbreviations above.

### M1 — A BFF that must be named as actor is registered as an agent, never holds a token without `act`, and needs no exchange

**Decision.** A client that calls APIs for a signed-in person and must be named in `act` carries a marker on the client model (open item 1 proposes its name). Its tokens carry `act` from the first hop, under a delegation grant the person gives at sign-in (D2, D4). It reaches each API by naming it in `resource` at `/authorize` (and at `/par` once that is built) and at the code and refresh grants, through ADR-IAM-009's rules A1 and A2, which are built (`api/TokenService.java:232-254`, `api/RefreshService.java:209-218`). No token exchange is needed for this, and the exchange grant is not enabled for it.

- **Type-level guard.** D7 guard 3 is extended to the first hop. The domain type for a delegated access token cannot be constructed without a non-empty actor and a `cnf`. The code and refresh paths mint every access token through one function that returns that type whenever the client carries the marker. An architecture test pins that the access-token signer calls of those paths (`api/TokenService.java:257`, `api/RefreshService.java:335`) are reached only through that function, and a response-level test checks that every access token issued to a marked client carries `act` and `cnf`.
- **No `client_credentials`.** The marker and the `client_credentials` grant are refused together, at write and by a database `CHECK`. A `client_credentials` token names no person, so it would be a token the client holds without `act`. An agent acting for itself is an autonomous root (D2), registered separately.

**Consequences.**
1. A BFF that calls one API forwards the token it received at sign-in. One that calls several refreshes once per API per access-token lifetime. Under `standard` each refresh rotates (ADR-IAM-010 D5) and the reuse grace is off by default (`iam.refresh.reuse-grace`), so the BFF serialises refreshes within one session or a concurrent pair burns the family. Under `fapi2` nothing rotates.
2. Refresh tokens need `offline_access` in the grant and a UUID subject (`api/TokenService.java:369-372`), so the consent screen shows it.
3. The consent screen is D4's delegation grant: the BFF, the APIs, the scopes, depth 1, no sub-agents and an expiry. ADR-IAM-004 D1 already asks for consent for every client, so the screen is not new; its content is. The person is asked again when the grant expires and when an API is added, since an audience added later never enters an existing family (ADR-IAM-009 D3, rule A2).
4. The `resource` the BFF requests for each outbound route comes from its fixed allow-list of routes, never from the incoming request (RFC 10017 §6.1.3.6). This is a requirement on the BFF, stated in the client guide; tessera's one-audience rule limits a token that leaks to the API it names.
5. D2's same-actor exchange from a hop-1 token stays available to such a client once the exchange grant ships under D6's rollout. It is not needed for the use this amendment covers.
6. Threat model rows 18 to 21, 23 to 25 and 28 apply on the code and refresh grants for a marked client, and each needs a test on that path besides the planned exchange tests. Rows 22, 26 and 27 do not apply at the first hop.
7. Route B (a BFF exchanging its own sign-in token) is reopened if a deployment needs one client to hold tokens without `act` for some APIs.

**Why.** It is the BFF pattern of RFC 10017 with standard parameters added, `resource` (RFC 8707 §2.2) and a DPoP proof (RFC 9449 §5), so a stock OIDC client with only the issuer URL still works for a BFF that calls one API. It stays inside the code flow that FAPI 2.0 had analysed (§5.3.2.1 Note 2). And it keeps D2 consequence 1 whole: only tokens that already carry `act` enter an exchange.

### M2 — A marked client authenticates by key, with its long-term key in separate custody

**Decision.** A marked client authenticates at `/token` by key on the code and refresh grants: `private_key_jwt`, or mTLS once RFC 8705 §2 authentication is built (D1). A client secret is refused for a marked client at write, by D7 guard 1's domain invariant and database `CHECK` extended to the marker, and at use with `invalid_client`. Its effective `exchange.actor-proof` level is at least `client-attested-key`: the assertion names the DPoP key in `cnf.jkt`, and the long-term client key is held in separate custody, a key service the host can ask to sign but cannot read. The configuration point keeps its name. Its sender constraint is `dpop` only until the certificate trust switch ships, because today the certificate thumbprint comes from a request header and becomes `cnf` unchecked (`api/TokenService.java:329-330`); after that `mtls` is allowed too, and `none` never (D5; ADR-IAM-009 D1 consequence 9).

**Consequences.**
1. `TokenRequestCommand` and `RefreshCommand` carry the assertion, both services authenticate by it (`api/TokenService.java:198-214`, `api/RefreshService.java:352-368` take a secret only today), and the refusal of assertions outside `client_credentials` (`rest/TokenResource.java:122-125`) is lifted for the code and refresh grants. `/revoke` and `/introspect` already accept assertions (commit `8caf926`).
2. The DPoP key the assertion names may be shared by the BFF's instances, as ADR-IAM-009 D1 consequence 6 requires under strict continuity, or be per instance with sessions pinned to an instance.

**Declared residual.** A BFF host holds every session's refresh token, the means to have its client key sign, and the DPoP key. An attacker who controls the host can refresh silently for every session while the compromise lasts. Separate custody means nothing reusable leaves the host, so the compromise ends when the host is recovered; it does not prevent use during the compromise.

**Why.** The floor this record keeps in every state names a key-authenticated actor, and `act` names an actor; D7 guard 1 wrote the key rule for clients registered for the exchange grant only. A BFF is one client holding every user's grant, so the RFC 9449 §11.11 gap that `client-attested-key` closes, and the theft of its long-term key, would each reach every user at once.

### M3 — Issuing at the first hop has its own gate, and the marker cannot be stored before it is met

**Decision.** Tessera issues no hop-1 token carrying `act` until all of these have shipped:
1. The lineage store recording hop-1 tokens with their grant and refresh family, the fail-closed active check, and introspection that echoes `act` (D6).
2. The delegation grant with its expiry, its check at `/authorize`, its consent page, and a way for the person to withdraw it; the consent port can only check and record today (`api/port/out/ConsentStorePort.java:24,35`).
3. DPoP for confidential clients at the code grant, a DPoP proof on the refresh command (`rest/TokenResource.java:148-149` builds it without one), and a refresh that proves the family's binding, keeps `cnf`, scope and realm (ADR-IAM-009 D1, D2) and re-emits `act` (D2 consequence 4).
4. Key authentication on the code and refresh grants (M2), with the global `private_key_jwt` spent set of D1; the assertion replay store is per instance today (`rest/token/NimbusClientAssertionVerifier.java:84-131`).
5. A DPoP proof `jti` store shared across instances.
6. The resource registration attribute "verifies sender constraint" (D5): a token carrying `act` is minted only for a resource that has it.
7. Sender constraint `dpop` only, until the certificate trust switch ships (M2).
8. The realm's opaque id that `act.iss` names (D2; ADR-IAM-011 D2).
9. The hop-1 lifetime cap (M4), and the DPoP age and skew bounds.

**Enforcement.** The marker enters the client model and the operator's declaration (ADR-IAM-009 D5) only in the change that completes this list. From then on, the declaration writer refuses to set the marker, and startup fails, while the shared replay stores or the lineage store are not configured. The shared replay stores are an explicit backend setting, never inferred from the number of instances, so a single-node deployment must configure them too before it may mark a client. Startup can check only the markers the declaration names, because stored rows sit behind per-tenant row-level security (as ADR-IAM-009 D1 consequence 2 notes for `mtls`), so a stored marker is also refused at use with `invalid_client` while the stores or lineage are missing. A test pins each refusal. The exchange grant's rollout (D6) is unchanged and is not a prerequisite of the first hop.

**Why.** D6's decision records hop-1 tokens in lineage, but its rollout paragraph gates only the exchange grant. Without a gate of its own, hop 1 would either wait for the whole exchange grant, whose rollout needs the forwarded-proof store and the hand-off rules hop 1 never uses, or ship below the floor this record keeps: per-instance replay stores, a header-trusted certificate, or tokens nobody can revoke.

### M4 — The life cycle of a hop-1 family and its tokens

**Decision.**
1. A refresh-token family issued to a marked client records its delegation grant. A refresh after the grant has expired or been withdrawn is `invalid_grant`, and withdrawal also revokes the family. RFC 9700 §4.14.2 requires a refresh token to be bound to the scope and resource servers the resource owner consented to; the grant is that consent.
2. A refreshed token takes `act` from the family, never from the request, keeps the persisted `cnf`, the scope and the realm claims, and its `exp` is no later than the grant's expiry (D3, applied at the first hop).
3. Revoking a family on any path, sign-out, a replay burn or `/revoke`, deactivates every recorded hop-1 access token issued from it, through the family id that lineage records.
4. Setting or clearing the marker moves the client's `grants_valid_after` (ADR-IAM-009 D5) to the time of the change, so families created before it end and no client holds a family minted under the other rule. Only the operator sets or clears it, through the audited declaration; threat model row 29 extends to the marker.
5. A hop-1 access token lives at most 15 minutes; the default is 5 minutes, today's default for the code grant (`rest/config/AuthFlowConfig.java:35-36`). A larger configured value fails startup. This is the cap D6 consequence 1 relies on.

**Consequences.**
1. No session that depends on a marked BFF's tokens outlives the person's grant. The BFF's own cookie session should end when its refresh token can no longer be used (RFC 10017 §6.1.2.2).
2. The family gains a grant reference, beside the binding and resource columns of ADR-IAM-009 D4.
3. A resource server that validates locally sees a revocation within 15 minutes at most; an operation it cannot undo introspects instead (D6 consequence 1).

### M5 — The assurance levels of the current hop are a top-level claim, not members of `act`

**Decision.** The effective levels of the hop that presents the token (`exchange.actor-proof`, `handoff.redeemer-binding`) go in one top-level claim, a JSON object with one member per configuration point, provisionally named `actor_assurance` (open item 5). `act` carries only the actor's identity, `iss` and `sub`. This amends D2's sentence "Each `act` object also carries the hop's effective levels" and configuration rule 5, "stamped into its `act` object". The levels of earlier hops stay in lineage.

**Why.** RFC 8693 §4.1 says the claims inside `act` "pertain only to the identity of the actor", and that a consumer applying access-control policy "MUST only consider the token's top-level claims and the party identified as the current actor". Levels inside `act` would be a deviation that a conforming resource server is told to ignore. Chain monotonicity (rule 4) makes the current hop's level at least every earlier hop's, so a top-level claim for the current hop carries everything a resource server needs, as `acr` does for a person.

### Threat model rows to add on acceptance

- **Client hijacking through the BFF** (RFC 10017 §5.2.3, §6.1.4.1): malicious code in the browser application sends requests through the BFF, which attaches the user's token. `act` does not prevent it, and RFC 10017 says nothing will apart from stopping the malicious code. Declared residual, bounded by single-audience, short-lived tokens (M4) and by the BFF's own anomaly detection and rate limits.
- **Token leakage to a wrong host** (RFC 10017 §6.1.3.6): the BFF is steered into forwarding a token to an unintended server. Mitigation: the outbound `resource` comes from the BFF's fixed route allow-list, never from the request (M1 consequence 4), and each token names one API.
- **Row 29** extends to the marker: someone other than the operator sets or clears it (M4).

On acceptance these were added to the [threat model](../security/threat-model.md) as rows 30 and 31, and row 29 was extended.

### Declared residuals (Amendment 1)

- **BFF key custody** (M2): silent refresh for every session while the host is compromised.
- **Lineage outage:** the active check fails closed (D6 consequence 3). For a marked BFF that stops every refresh and every introspection of its users' tokens: every user of the web application, not only agents, loses access until lineage recovers.
- **Client hijacking through the BFF**, above.

### Rejected alternatives (Amendment 1)

- **Route B: the BFF exchanges its own sign-in token, which has no `act`.** It reverses D2 consequence 1 for a new kind of recorded root, leaves the BFF holding tokens for the user without `act` whose safety rests on its audience list naming only its own URL, adds an issuing path outside the RFC 10017 BFF pattern and outside the flows FAPI 2.0 has analysed, and needs the whole exchange grant and D6's rollout first. It gives nothing that M1 and D2's same-actor exchange do not. Reopen it if a deployment needs one client to hold tokens without `act` for some APIs and with `act` for others, or if a BFF library is found that can perform an RFC 8693 exchange but cannot send `resource` on refresh.
- **ADR-IAM-004 consent plus the operator's audience list as the delegation basis, with no grant.** Client registration would become the authority to act, which threat row 18 refuses, and it would bring back the first-party exemption ADR-IAM-004 D1 rejected.
- **An open-ended grant for a first-party BFF, so that its users are not asked again.** D4 never allows an open-ended grant.
- **Taking the actor from `client_id`, which every RFC 9068 access token already carries.** Rejected by this record already: a token issued to a client says nothing about whose authority it uses.
- **`client_credentials` on a marked client.** It would issue the client tokens without `act`, which M1 rules out by construction.
- **Keeping the levels inside `act` and declaring the deviation from RFC 8693 §4.1.** A conforming resource server would be told to ignore what it is meant to check.

### Options for the decision (Amendment 1)

Listed for the maintainers, not decided here.
1. **No refresh rotation for marked, confidential, sender-constrained clients under `standard`.** FAPI 2.0 §5.3.2.1 Note 1 says rotation brings no security benefit for confidential clients with sender-constrained tokens, and RFC 9700 §4.14.2 asks for rotation or sender constraint only for public clients. It removes the concurrent-refresh burn of M1 consequence 1. It would amend ADR-IAM-010 D5.
2. **Per-task scopes.** A per-task scope is never covered by a standing grant (D4), so a BFF that needs one runs a fresh `/authorize` with `authorization_details` (RFC 9396) for that task.
3. **A stock-library check before acceptance.** Run a stock BFF library against tessera to see whether it sends `resource` on refresh and can keep one access token per API.

### Open items (Amendment 1)

1. **The marker's name.** `ClientUse.ACTS_FOR_PERSON` (`dom/client/ClientUse.java:9`) already names the code and refresh grants for a profile check, so the marker needs another name. *Recommendation:* `named_actor`, a client named in `act` on every token it receives, with "agent" kept in this record's text.
2. **The grant's expiry for a BFF.** D4's default of 30 days applies. *Recommendation:* the delegation-grant work decides whether the operator may set another bounded value per client; it is never open-ended.
3. **Whether a stock BFF library sends `resource` on refresh and holds one access token per API** (option 3). Not verified.
4. **The lineage write rate,** one row per issued token, so sessions times APIs per access-token lifetime. Measured with the lineage change.
5. **The name of the assurance-level claim** of M5, fixed in the change that adds it. The final name should be collision-resistant or registered (RFC 7519 §4.2, §4.3).
