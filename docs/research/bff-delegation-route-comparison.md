# How a back-end-for-frontend gets a token that names the user and itself: two routes compared

| Field | Value |
|---|---|
| Date | 2026-12-09, revised the same day after two independent reviews |
| Status | The recommendation, route A, was accepted by the maintainers on 2026-12-09 and is recorded as [ADR-IAM-007 Amendment 1](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md#amendment-1-accepted--a-back-end-for-frontend-is-a-delegated-client-from-the-first-hop) (Accepted). The options for the decision below stay open. |
| Question | A confidential back-end-for-frontend (BFF) signs users in with the authorization-code flow and must call resource servers with a token whose `sub` is the user and whose `act` is the BFF, for one resource audience. Under ADR-IAM-007 as accepted, which route gets it there: the BFF registered as a delegated (agent) client, so its tokens carry `act` from the first hop (route A), or an amendment that lets the BFF exchange its own sign-in token, which has no `act` (route B)? |
| Answer | **Route A.** It needs no token exchange grant and no change to the accepted exchange rules. It is not cheap: most of what it waits on is ADR-IAM-009 and ADR-IAM-011 work that every BFF needs anyway, and it has its own gate (Amendment 1, M3). Route B needs all of that too, plus the exchange grant, and widens the set of subject tokens the exchange accepts. |
| Source state | tessera `main` at `648cd97`, re-checked against `origin/main` on the revision date (unchanged). Path abbreviations as in ADR-IAM-007: `api/`, `dom/`, `rest/`, `pers/`, `mig/`. |
| Relates to | [ADR-IAM-007](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md) (D1 to D7), [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) (D1 to D5), [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) (D5), [ADR-IAM-011](../adr/ADR-IAM-011-realm-chosen-by-issuer-url.md) (D2), [ADR-IAM-004](../adr/ADR-IAM-004-end-user-session-and-consent.md) (D1), [agent delegation profile](agent-delegation-profile.md), [agent delegation decisions](agent-delegation-decisions.md), [Quarkus OIDC DPoP on the code flow](quarkus-oidc-dpop-code-flow-2026-11.md), [threat model](../security/threat-model.md) rows 18 to 29 |

## Background

A back-end-for-frontend is the server half of a browser application. The browser never sees a token: it holds a session cookie, and the BFF holds the user's tokens and attaches one to each call it forwards to an API. RFC 10017 (BCP 212, OAuth 2.0 for Browser-Based Applications) lists it first of its three patterns, which it presents "in decreasing order of security" (§6). The BFF in it is an ordinary confidential OAuth client that signs the user in with the authorization-code flow and refreshes with its own client authentication (§6.1, §6.1.2.2).

An API that receives such a call today sees a token for the user, issued to the BFF (`client_id`, RFC 9068 §2.2). It cannot tell from the token whether the user's own application or a server acting for the user presented it. Some deployments want that distinction in the token itself: `sub` names the user, and an `act` claim (RFC 8693 §4.1) names the BFF as the party acting. The API then authorizes the pair, not the user alone.

ADR-IAM-007 already defines how `act` enters a tessera token. It decided that the token exchange grant is for delegation only, that the actor is the key-authenticated client, that every hop narrows, and that every delegated token is bound and revocable through a lineage store. It also decided which tokens an exchange accepts as input, and that is where a BFF meets a wall.

## The problem

ADR-IAM-007 D2 accepts a subject token only if tessera recorded it in lineage, which happens for tokens that already carry `act` (a hop-1 agent token, an exchanged token, a hand-off token) and for an autonomous root. Its consequence 1 says it outright: "a token without `act` that is not recorded is never a subject token". The same-actor rule then requires the authenticated client to equal the subject token's outermost `act.sub`.

A BFF registered as an ordinary confidential client receives, at sign-in, an access token with `sub` = the user and no `act`. That token is not recorded, so it can never be exchanged, and no other path in the accepted record turns it into a token naming the BFF as actor. As written, a BFF that is not registered as an agent has no route to the token it needs.

Two ways out were raised. Route A registers the BFF as an agent client, which ADR-IAM-007 D2 already describes as the first hop of a chain: its sign-in tokens carry `act` from the start, and a refresh naming one `resource` (RFC 8707) gives a token for one API. Route B amends ADR-IAM-007 so that a confidential BFF may exchange its own sign-in token, which has no `act`, for one with `sub` = the user and `act` = the BFF, under recorded consent.

## What tessera does today

Read at `648cd97`. Only facts that decide between the routes, or that either route depends on, are listed.

- **Grants.** `GrantType` permits authorization code, client credentials and refresh token, and excludes token exchange by design (`dom/client/grant/GrantType.java:19-20`). `/token` dispatches on grant-type string literals (`rest/TokenResource.java:64-66,127,143,153,170-172`), so ADR-IAM-007 D7's guard 0 is not built. Access tokens are signed at three call sites, one per grant (`api/TokenService.java:257`, `api/RefreshService.java:335`, `api/ClientCredentialsService.java:184`).
- **No `act` anywhere.** No main-code path writes an `act` claim. The access-token claims carry `cnf` when bound (`dom/authcode/IssuedTokenClaims.java:107`) and the realm claims on every token (`:225-233`, commit `2291c0e`), which ADR-IAM-011 D2 later removes in favour of `iss`. A client has no agent marker (`dom/client/ConfidentialClient.java:46`). The existing `ClientUse.ACTS_FOR_PERSON` (`dom/client/ClientUse.java:9`) names the code and refresh grants for a profile check, not an actor, so a new marker needs another name.
- **Per-resource audience is built.** `/authorize` takes repeated `resource` (`rest/AuthorizeResource.java:113,174-177`). At the code grant, ADR-IAM-009's rule A1 picks one audience from the grant's set and the client's `user_audiences` (`api/TokenService.java:232-254`). At refresh, rule A2 picks one from the family's `granted_resources`, checked before rotation (`api/RefreshService.java:209-218,312-320`). The columns are `oauth_client.user_audiences` and `refresh_token_family.granted_resources` (`mig/V19__per_resource_audience.sql`). So a refresh naming one `resource` already yields a token for that one API. Pushed authorization requests (`/par`) and the `fapi2` profile are not built yet.
- **Refresh tokens** are issued only when the grant includes `offline_access` and the subject is a UUID (`api/TokenService.java:369-372`). Every refresh rotates, and the reuse grace that tolerates a concurrent second presentation is opt-in, off by default (`iam.refresh.reuse-grace`, `PT0S`, `rest/config/RefreshConfig.java:42-43`).
- **Binding.** At the code grant a public client must send a DPoP proof; a confidential client is bound only by a certificate thumbprint taken from a request header, or receives an unbound Bearer token when `require-sender-constraint` is off (`api/TokenService.java:300-333`; the header-derived thumbprint becomes `cnf` at `:329-330`). A refresh mints an unbound token without scope (`api/RefreshService.java:322-336`), and the refresh command carries no DPoP proof (`rest/TokenResource.java:148-149`). These are the open work of ADR-IAM-009 D1 and D2.
- **Client authentication.** At `/token` a client assertion (`private_key_jwt`) is accepted only on `client_credentials` (`rest/TokenResource.java:122-125`); the code and refresh grants authenticate a confidential client by secret only (`api/TokenService.java:198-214`, `api/RefreshService.java:352-368`), and neither command carries an assertion. `/revoke` and `/introspect` already accept client assertions (`rest/RevokeResource.java:66-74`, `rest/IntrospectResource.java:69-77`, commit `8caf926`). The assertion replay store is per instance (`rest/token/NimbusClientAssertionVerifier.java:84-131`), and so is the DPoP proof store.
- **Consent.** `/authorize` issues no code without stored consent for the requested scopes (`api/AuthorizationService.java:76`). Consent is one row per `(user, client)` with a scope set (`mig/V3__iam_core_entities.sql:80-90`); it has no resources, depth or expiry, which ADR-IAM-007 D4's delegation grant adds. The consent port can check and record consent but not withdraw it (`api/port/out/ConsentStorePort.java:24,35`).
- **Introspection** echoes `iss`, `aud`, `cnf` and the true `token_type` and answers per audience (commit `3bffeaf`); it has no `act` to echo yet.
- **Lineage** does not exist: no table, port or service records tokens.
- **Lifetimes.** The access-token lifetime defaults to five minutes and has no upper bound (`rest/config/AuthFlowConfig.java:35-36`).

## Route A: the BFF is a delegated client from the first hop

**How it works.** The BFF is registered as an agent in ADR-IAM-007's sense, authenticating by key (`private_key_jwt`) with sender constraint `dpop`, and with the APIs it calls in `user_audiences`. The user signs in through the BFF with the authorization-code flow, asking for `offline_access` and naming those APIs in `resource`. The consent screen is ADR-IAM-007 D4's delegation grant: the BFF, the APIs, the scopes, depth 1, no sub-agents, and an expiry. The access token that comes back has `sub` = the user, `act` = `{iss: <realm issuer>, sub: <BFF client id>}`, one `aud`, `cnf.jkt`, and the hop's assurance levels; tessera records it in lineage. If the BFF calls one API, that token is already the token it forwards. If it calls several, it refreshes once per API per access-token lifetime, naming that API in `resource`; each refresh proves the family's DPoP key (ADR-IAM-009 D2) and re-emits `act` (ADR-IAM-007 D2 consequence 4). Withdrawing the grant refuses the next refresh, and lineage deactivates the recorded tokens.

**What it changes in the accepted record.** Nothing in D1 to D7 is reversed: D2 already names "the authorization-code flow for a client registered as an agent, whose token already carries `act`" as the first way a chain grows. Several rules are implicit or missing for a client that only ever works at hop 1, and the amendment states them as M1 to M5: the route itself, with a type-level guard and no `client_credentials` for such a client (M1); key authentication, with the actor-proof level and key custody a shared web back end needs (M2); a gate for hop-1 issuance of its own, complete enough that hop 1 never ships below the record's floor (M3); the life cycle of a hop-1 family and its tokens, with a lifetime cap (M4); and where the assurance levels go (M5).

**Standards.**
- RFC 8693: §4.1 defines `act` as a JWT claim, and §4 defines the claims for JWTs generally, not only for tokens an exchange issued. §1.1 describes delegation as A keeping its own identity while acting for B, "In a sense, A is an agent for B", which is what a BFF calling an API for a user does. Issuing a composite token is "at the discretion of the authorization server and applicable policy" (§1.1). Route A uses the claim without the grant. §4.1 also says that the members of `act` "pertain only to the identity of the actor", which is why M5 moves the assurance levels out of it.
- RFC 8707: §2.2 lets a refresh request name a subset of the originally granted resources, and says the refresh token stays bound to the full original grant. That is ADR-IAM-009's rule A2, already built.
- RFC 9449: §5 requires a proof on every token request, the refresh grant included; §7 requires a proof with `ath` on every request to a protected resource. The BFF sends both. A Quarkus OIDC back end was measured sending the token-endpoint proofs through `OidcRequestFilter` (research note of 2026-11-19); proofs to the APIs need the BFF's own client filter in either route.
- RFC 9700: §4.14.2 requires a refresh token to be "bound to the scope and resource servers as consented by the resource owner", which supports ending a hop-1 family when the person's grant ends (M4). It requires replay detection by sender constraint or rotation for public clients; for a confidential client it relies on client authentication.
- RFC 10017 (BCP 212, August 2026): the BFF "interacts with the authorization server as a confidential OAuth client", obtains tokens with the code flow, refreshes with client authentication (§6.1, §6.1.2.2), and the RFC names key-based client authentication and sender-constrained tokens as the BFF's advanced security (§6.1.3.7). Token exchange appears nowhere in the BFF pattern. Route A is the pattern unchanged, plus `resource`.
- FAPI 2.0 Security Profile (Final): confidential clients only, sender-constrained access tokens only, `private_key_jwt` or mTLS client authentication (§5.3.2.1), with PAR and PKCE on the code flow (§5.3.2.2). Note 1 of §5.3.2.1 forbids refresh rotation except in extraordinary circumstances, because it gives no security benefit for confidential clients with sender-constrained tokens. Note 2 says that "only the authorization code flow and CIBA flows have been through a detailed security analysis". Route A stays inside the analysed code flow and its refresh; `act` is an extra access-token claim, which the profile does not constrain.
- OIDC Core: the ID token's `aud` contains the client (§2) and is unchanged; a refresh authenticates with the client's registered method and may return an ID token with the same `iss`, `sub` and `aud` (§12.1, §12.2). Nothing in OIDC Core constrains the access token's content.

**The stock-client test.** A stock OIDC library configured with only the issuer URL signs in and refreshes as it does today. For a BFF that calls one API, route A adds only standard things to what it sends: `resource` (RFC 8707), a DPoP proof (RFC 9449), and a `private_key_jwt` assertion (OIDC Core §9). The token it gets back is still an RFC 9068 JWT with registered claims plus the assurance-level claim of M5, which a resource server may ignore. No tessera-specific parameter is involved. A BFF that calls several APIs holds one access token per API per session, which a stock library's session handling does not do, so it needs custom code in either route. Neither route needs a tenant claim: once ADR-IAM-011 ships, `iss` names the realm, and an API that needs its own tenant reads a per-user claim (ADR-IAM-011 D2 consequence 5).

**Consent and UX.** ADR-IAM-004 D1 already asks every client's users for consent, with no first-party exemption, so route A adds no new screen. It changes what the screen says: the BFF is named as acting for the user at the listed APIs until an expiry. ADR-IAM-007 D4 makes that expiry mandatory (default 30 days, never open-ended), so a user is asked again at the latest when the grant expires, where today a consent row lasts until the scopes change. Adding an API later also asks again, because an audience registered later never enters an existing family (ADR-IAM-009 D3, rule A2) and changing a grant dimension asks again (ADR-IAM-007 D4). The person also needs a way to withdraw the grant, which does not exist today.

**Refresh.** One family per user session holds the binding, the granted resources and the grant. Under `standard` every refresh rotates (ADR-IAM-010 D5) and the reuse grace is off by default, so a BFF calling several APIs refreshes several times per access-token lifetime and must serialise refreshes within one session: two concurrent refreshes of one family burn it and sign the user out. Under `fapi2`, which is not built yet, nothing rotates. Each issued token is a lineage row, so the lineage write rate is sessions times APIs per access-token lifetime.

**Threat rows.** Rows that were written for the exchange become reachable through the code and refresh grants, and each needs a test on that path, not only the planned `TokenExchangeFlowTest` cases.
- Row 18: the basis is the hop-1 grant; a code or refresh for a delegated client without a live grant is refused.
- Row 19: every token minted for a delegated client carries `act`, which the token type enforces (M1).
- Row 20: a refresh naming a resource outside `granted_resources`, or a wider scope, is refused (rule A2 and ADR-IAM-009 D2; `ResourceIndicatorFlowTest` and `RefreshAudienceTest` cover the audience half today).
- Row 21: no hop-1 token or family outlives the grant (M4).
- Row 23: the hop-1 token and its refreshes are DPoP-bound with continuity, and only `dpop` is allowed until certificates are believed (M3).
- Row 24: `act` is built by tessera from the key-authenticated client.
- Row 25: hop-1 tokens are recorded, and withdrawal or a revoked family cascades (M4).
- Row 28: the hop's levels are stamped at hop 1 (M5).
- Row 29 extends to the marker: only the operator sets or clears it, through the audited declaration of ADR-IAM-009 D5 (M4).
- Rows 22, 26 and 27 do not apply: no chain grows beyond hop 1 and no proof is forwarded.
- Two rows are new, both from RFC 10017's threat analysis of the BFF. **Client hijacking through the BFF** (§6.1.4.1): malicious code in the browser application sends requests through the BFF, which attaches the user's token; `act` does not prevent it, and RFC 10017 says nothing will apart from stopping the malicious code, so it is a declared residual, bounded by single-audience, short-lived tokens and by the BFF's own anomaly detection and rate limits. **Token leakage to a wrong host** (§6.1.3.6): the BFF is steered into forwarding a token to an unintended server; the rule is that the `resource` the BFF requests for each outbound route comes from its fixed allow-list of routes, never from the incoming request, and tessera's one-audience rule limits a leaked token to the API it names.

**Declared residuals.**
- **Key custody.** A BFF holds every session's refresh token, its client key and, under ADR-IAM-009 strict continuity, one DPoP key shared by its instances (ADR-IAM-009 D1 consequence 6). An attacker who controls the host can therefore refresh silently for every session while the compromise lasts. M2 requires `client-attested-key` with the long-term key in separate custody (a key service the host can ask to sign but cannot read), so the compromise ends when the host is recovered and nothing reusable leaves it; it does not prevent use during the compromise.
- **Lineage outage.** The active check fails closed (ADR-IAM-007 D6 consequence 3). For a delegated BFF that means every refresh and every introspection of its users' tokens fails during an outage: every user of the web application, not only agents, loses access until it recovers.

**What tessera builds.** Every item is required by ADR-IAM-007, ADR-IAM-009 or ADR-IAM-011 already, or by the amendment's gate (M3); route A only changes the order.
1. Key authentication on the code and refresh grants: carry the assertion on `TokenRequestCommand` and `RefreshCommand`, authenticate by it in both services (`api/TokenService.java:198-214`, `api/RefreshService.java:352-368`), lift the `client_credentials`-only refusal (`rest/TokenResource.java:122-125`), and make the `private_key_jwt` spent set global (ADR-IAM-007 D1).
2. DPoP for confidential clients at the code grant (`api/TokenService.java:300-333`, ADR-IAM-009 D1), a DPoP proof on the refresh command (`rest/TokenResource.java:148-149`) and a refresh that proves the family's binding and keeps `cnf`, scope and realm (`api/RefreshService.java:322-336`, ADR-IAM-009 D2), `dpop_jkt` at `/authorize` (ADR-IAM-007 D5), and a DPoP proof `jti` store shared across instances.
3. The marker on the client model (`dom/client/ConfidentialClient.java`), set only through the operator's declaration (ADR-IAM-009 D5), with its write refusals (M1, M2), and the resource attribute "verifies sender constraint" (ADR-IAM-007 D5).
4. The delegation grant: the consent schema grows by resources, depth, sub-agents and expiry beside `consent` (`mig/V3__iam_core_entities.sql:80-90`), the consent page names the BFF as actor, `/authorize` checks the grant where it checks consent today (`api/AuthorizationService.java:76`), and the person can withdraw it.
5. `act` at hop 1 on the code grant and on refresh, through one token type and one mint function (M1): the family records the grant and the actor, `act.iss` is the realm's issuer (which waits for ADR-IAM-011's opaque realm id), and the assurance levels go in a top-level claim (M5).
6. The lineage store for hop-1 tokens: record each token with its grant and family, deactivate on withdrawal and on family revocation, fail closed at introspection, and echo `act` there (ADR-IAM-007 D6, D6 consequence 2).
7. The hop-1 lifetime cap (M4) and the existing DPoP age and skew bounds.
What route A does not need: the `TokenExchange` member of `GrantType`, D7's dispatch guard for it, the exchange policy of D3, the forwarded-proof store of `exchange.intermediary`, and the hand-off.

## Route B: the BFF exchanges its own sign-in token

**How it works.** The BFF is an ordinary confidential client. Its sign-in token has `sub` = the user, no `act`, and `aud` = its own URL. For each API it calls, it sends an RFC 8693 request with that token as `subject_token`, `resource` naming the API, its client assertion and a DPoP proof for the subject token's `cnf`, and gets back `sub` = the user, `act` = the BFF, one `aud`, bound to the same key, with no refresh token (ADR-IAM-007 D3). When the sign-in token is refreshed, the BFF exchanges again, since an exchanged token never outlives its subject token.

**What it changes in the accepted record.** D2's consequence 1 must admit a new kind of subject token: a code- or refresh-grant access token without `act`, issued to the client now presenting it, for a client registered for this use, and recorded in lineage as a root. This is the autonomous-root rule of 2026-10-30 extended to a person's sign-in token. D6 must record those roots. D4's basis must be checked on a token that names no actor. And D7's whole guard set must ship, because the exchange grant is enabled for the first time.

**Standards.**
- RFC 8693: permitted, since who may exchange what is the authorization server's policy (§1.1, §2.1). But its own picture of delegation is a resource server A calling a back end C for a user B with a token A received (§1.1), which is ADR-IAM-007's intermediary case, not a client re-minting its own token with an annotation. §2.1 also notes that an exchange "does not create a tight linkage between the input and output tokens", so the revocation tessera needs comes from lineage, not from the protocol.
- RFC 8707 and RFC 9449: as route A, on one more request type (RFC 9449 §5 covers extension grants).
- RFC 10017: not described by the BFF pattern, which obtains its tokens from the code and refresh grants.
- FAPI 2.0: the profile is written to admit other grants with its general requirements (§5.3.2.1 Note 2), so a conforming exchange is possible, but it is unanalysed: only the code flow and CIBA have been through the detailed security analysis. Under a `fapi2` tenant, tessera would offer a second, unanalysed way to mint the same user's tokens.
- OIDC Core: unaffected, as in route A.

**The stock-client test.** Stock OIDC relying-party libraries sign in and refresh; an RFC 8693 request with a DPoP proof for the subject token is extra code or an extra library in the BFF, even for one API. Whether the library this deployment uses offers it was not checked.

**Consent and UX.** The same as route A. The exchange must rest on a delegation basis (D4), and the only time a person can give it is the sign-in consent, so the screen and its expiry are the same. A route B that skipped the grant and treated the ADR-IAM-004 consent plus the operator's audience list as the basis would make client registration the authority to act, which threat row 18 refuses ("Client authentication alone is never a basis"), and would reintroduce the first-party exemption ADR-IAM-004 rejected.

**Refresh.** One refresh of the sign-in token per lifetime, plus one exchange per API, each a lineage row. Fewer rotations under `standard` than route A when several APIs are called; the same under `fapi2`, which does not rotate.

**Threat rows.** Row 24 changes: the subject-token admission rule, written so that only tokens already carrying `act` enter an exchange, admits tokens without `act`. Row 19 holds for the output but gains a condition: the BFF's sign-in token is itself a token for the user with no `act`, so if `user_audiences` ever lists an API, the BFF can get an impersonation-shaped token for that API straight from the code or refresh grant. Route B's safety then rests on the registration keeping the BFF's own URL as its only user audience, where route A makes every token the BFF holds carry `act` by construction. Rows 18, 21 and 25 extend to the new root kind. Rows 20, 23 and 28 apply as written. The two new BFF rows and both declared residuals apply unchanged. The exchange grant also brings every row the accepted record pins on its enabling change (D7 guard 5).

**What tessera builds.** Everything route A builds except the hop-1 `act` and the marker, plus: the `TokenExchange` member and dispatch through the type (D7 guards 0 and 3), the registration invariant and database check (guard 1), the off-by-default switch (guard 2), the one exchange policy with its refusal tests (guard 4), the exchanged-token type, the new root kind in lineage, and every remaining rollout prerequisite of D6 for the grant: lifetime caps, DPoP age and skew caps, the certificate trust switch and the closure of `require-sender-constraint=false`.

## Trade-offs

| | Route A: delegated client at hop 1 | Route B: exchange of the BFF's own token |
|---|---|---|
| Change to ADR-IAM-007 | Amendment M1 to M5; D1 to D7 stand, except that M5 moves the assurance levels out of `act` | D2 consequence 1 reversed for a new root kind; D4, D6 extended; first enablement of the grant |
| Requests per API per access-token lifetime | None for one API; one refresh per API for several | One exchange per API, plus the refresh |
| Tokens without `act` the BFF can hold | None, by construction (M1) | Its sign-in tokens; safe only while its audience list holds only its own URL |
| BFF client code | One API: standard (`resource`, DPoP, `private_key_jwt`). Several APIs: one token per API per session, custom code | Standard plus an RFC 8693 client with a subject-token proof; custom code for several APIs as well |
| RFC 10017 BFF pattern | Matches it | Outside it |
| FAPI 2.0 | Inside the analysed code flow and its refresh | Adds an unanalysed issuing path |
| Consent and UX | Delegation grant at sign-in; asked again at expiry; a way to withdraw | The same |
| Lineage writes | One per token (sessions × APIs per lifetime) | One per exchanged token, plus roots |
| Shared replay stores | Required: global assertion spent set, shared DPoP proof store | Required, plus the forwarded-proof store if intermediaries are ever enabled |
| Threat rows that change text | None; tests move to the code and refresh path; two new BFF rows; row 29 extends to the marker | 24 changes; 19 gains a registration condition; 18, 21, 25 extend; the same two new rows |
| Tessera work before the BFF gets its token | Key auth on code/refresh, DPoP for confidential clients, refresh binding, shared replay stores, marker and guard, grant with consent page and withdrawal, hop-1 `act`, hop-1 lineage, lifetime cap | All of route A's except hop-1 `act` and the marker, plus the exchange grant, its guards and the rest of D6's rollout prerequisites |

The one real cost of route A over route B is that a BFF calling several APIs refreshes once per API, which under `standard` means more rotations and a burnt family on a concurrent refresh. Option 1 below removes that cost. If it ever matters otherwise, ADR-IAM-007 D2's same-actor exchange, which is already accepted, lets the BFF exchange its hop-1 token for another API once the grant ships: route A plus the accepted record gives everything route B gives, without admitting tokens that carry no `act`.

## Size

An honest estimate, in the project's story points, not a commitment. Route A's own work, the marker with its guard, the delegation grant with consent page and withdrawal, hop-1 `act` on the code and refresh grants, the hop-1 lineage slice and the lifetime cap, is about **20 to 30 points**. Counting what the BFF waits on, about **50 to 70 points** over several sprints: most of ADR-IAM-009 (client modes with DPoP for confidential clients, refresh binding, the operator's declaration, key authentication on the code and refresh grants), ADR-IAM-011's opaque realm id that `act.iss` names, and the shared replay stores for assertions and DPoP proofs. Route B costs all of that minus the marker and hop-1 `act`, plus the exchange grant and its guards, so it is not cheaper.

## Options for the decision

Listed for the maintainers; none is decided here.
1. **No refresh rotation for delegated, confidential, sender-constrained clients under `standard`.** FAPI 2.0 §5.3.2.1 Note 1 says rotation gives no security benefit for confidential clients with sender-constrained tokens, and RFC 9700 §4.14.2 asks for rotation or sender constraint only for public clients. Exempting such clients removes the concurrent-refresh sign-out. It would amend ADR-IAM-010 D5.
2. **Per-task scopes.** A scope a resource server marks as per-task is never covered by a standing grant (ADR-IAM-007 D4), so a BFF that needs one runs a fresh `/authorize` with `authorization_details` (RFC 9396) for that task. Whether any API this pattern serves has such scopes is for the deployment.
3. **A short stock-library check before acceptance.** Run a stock BFF library against tessera to see whether it sends `resource` on refresh and can keep one access token per API. It decides how much custom code a BFF that calls several APIs needs, in either route.

## Recommendation

Route A. Register the BFF as a delegated client: it authenticates by key with its long-term key in separate custody, its tokens are DPoP-bound, it signs users in under a delegation grant with an expiry, and every token it holds carries `act` naming it. It reaches each API by naming it in `resource` at sign-in and at refresh, from a fixed allow-list of its routes. No exchange grant is enabled for it. Record this as a Proposed amendment to ADR-IAM-007 with rules M1 to M5, and record route B as rejected with the condition that would reopen it.

Reopen route B if a deployment needs one client to hold tokens without `act` for some APIs and with `act` for others, or if a BFF library is found that can perform an RFC 8693 exchange but cannot send `resource` on refresh.

## What this note could not verify

- Whether a stock BFF library can hold one access token per API from one refresh token and send `resource` on refresh (option 3). The Quarkus OIDC note measured DPoP on code and refresh, not `resource`, and its token propagation forwards one token per session.
- Whether that library offers an RFC 8693 client (route B's cost).
- The rate and storage cost of lineage rows under real traffic; neither route was built or measured.
- The consent page's wording for a BFF and the withdrawal page.

## Revision note

The first version cited the browser-based-apps guidance as Internet-Draft revision 27; it was published as RFC 10017 (BCP 212) in August 2026, and every citation now points to the RFC. The first version also listed client-assertion authentication at `/revoke` and `/introspect` as work to do; it shipped in `8caf926` before this note. The two independent reviews added the complete hop-1 gate, the type-level guard, the life-cycle rules, the declared residuals, the two BFF threat rows, the options, the size and the corrected FAPI 2.0 citation.

## Sources

Every source below was read on 2026-12-09 in its published text.

| Source | Version read | Sections used |
|---|---|---|
| RFC 8693, OAuth 2.0 Token Exchange | rfc-editor.org plain text, January 2020 | §1.1, §2.1, §4, §4.1, §4.4, §5 |
| RFC 8707, Resource Indicators for OAuth 2.0 | rfc-editor.org plain text, February 2020 | §2.2 |
| RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP) | rfc-editor.org plain text, September 2023 | §5, §7, §11.11 |
| RFC 9068, JWT Profile for OAuth 2.0 Access Tokens | rfc-editor.org plain text, October 2021 | §2.2 (`client_id`) |
| RFC 9700, Best Current Practice for OAuth 2.0 Security | rfc-editor.org plain text, January 2025 | §2.2.1, §4.14.2 |
| RFC 10017 (BCP 212), OAuth 2.0 for Browser-Based Applications | rfc-editor.org plain text, August 2026 | §5.2.3, §6, §6.1, §6.1.1, §6.1.2.2, §6.1.3.6, §6.1.3.7, §6.1.4.1 |
| FAPI 2.0 Security Profile | OpenID Foundation Final, published 22 February 2025 | §5.3.2.1 with Notes 1 and 2, §5.3.2.2, §5.3.4 |
| OpenID Connect Core 1.0 | incorporating errata set 2, 15 December 2023 | §2 (`aud`), §9, §12.1, §12.2 |
| Tessera source | `main` at `648cd97` | files cited above |
| Tessera records | ADR-IAM-004, 007, 009, 010, 011; the two agent-delegation design notes; the Quarkus OIDC DPoP note; the threat model | as cited |
