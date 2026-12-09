# How a back-end-for-frontend gets a token that names the user and itself: two routes compared

| Field | Value |
|---|---|
| Date | 2026-12-09 |
| Status | Research for a decision. Recommends route A. The Proposed amendment it leads to is [ADR-IAM-007 Amendment 1](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md#amendment-1-proposed--a-back-end-for-frontend-is-a-delegated-client-from-the-first-hop). Nothing here is in force. |
| Question | A confidential back-end-for-frontend (BFF) gateway signs users in with the authorization-code flow and must call resource servers with a token whose `sub` is the user and whose `act` is the BFF, for one resource audience. Under ADR-IAM-007 as accepted, which route gets it there: the BFF registered as a delegated (agent) client, so its tokens carry `act` from the first hop (route A), or an amendment that lets the BFF exchange its own sign-in token, which has no `act` (route B)? |
| Answer | **Route A.** It needs no token exchange grant, no change to the accepted exchange rules, and nothing in the BFF beyond standard OAuth parameters. Route B adds a second minting path whose only output route A already produces, and widens the set of subject tokens the exchange accepts. |
| Source state | tessera `main` at `648cd97`. Path abbreviations as in ADR-IAM-007: `api/`, `dom/`, `rest/`, `pers/`, `mig/`. |
| Relates to | [ADR-IAM-007](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md) (D2, D3, D4, D5, D6, D7), [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) (D2, D3), [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) (D5), [ADR-IAM-004](../adr/ADR-IAM-004-end-user-session-and-consent.md) (D1), [agent delegation profile](agent-delegation-profile.md), [agent delegation decisions](agent-delegation-decisions.md), [Quarkus OIDC DPoP on the code flow](quarkus-oidc-dpop-code-flow-2026-11.md), [threat model](../security/threat-model.md) rows 18 to 29 |

## Background

A back-end-for-frontend is the server half of a browser application. The browser never sees a token: it holds a session cookie, and the BFF holds the user's tokens and attaches one to each call it forwards to an API. The IETF's browser-based-apps guidance lists it first of its three patterns, which it presents "in decreasing order of security" (§6), and the BFF in it is an ordinary confidential OAuth client that signs the user in with the authorization-code flow and refreshes with its own client authentication.

An API that receives such a call today sees a token for the user, issued to the BFF (`client_id`, RFC 9068 §2.2). It cannot tell from the token whether the user's own application or a server acting for the user presented it. Some deployments want that distinction in the token itself: `sub` names the user, and an `act` claim (RFC 8693 §4.1) names the BFF as the party acting. The API then authorizes the pair, not the user alone.

ADR-IAM-007 already defines how `act` enters a tessera token. It decided that the token exchange grant is for delegation only, that the actor is the key-authenticated client, that every hop narrows, and that every delegated token is bound and revocable through a lineage store. It also decided which tokens an exchange accepts as input, and that is where a BFF meets a wall.

## The problem

ADR-IAM-007 D2 accepts a subject token only if tessera recorded it in lineage, which happens for tokens that already carry `act` (a hop-1 agent token, an exchanged token, a hand-off token) and for an autonomous root. Its consequence 1 says it outright: "a token without `act` that is not recorded is never a subject token". The same-actor rule then requires the authenticated client to equal the subject token's outermost `act.sub`.

A BFF registered as an ordinary confidential client receives, at sign-in, an access token with `sub` = the user and no `act`. That token is not recorded, so it can never be exchanged, and no other path in the accepted record turns it into a token naming the BFF as actor. As written, a BFF that is not registered as an agent has no route to the token it needs.

Two ways out were raised. Route A registers the BFF as an agent client, which ADR-IAM-007 D2 already describes as the first hop of a chain: its sign-in tokens carry `act` from the start, and a refresh naming one `resource` (RFC 8707) gives a token for one API. Route B amends ADR-IAM-007 so that a confidential BFF may exchange its own sign-in token, which has no `act`, for one with `sub` = the user and `act` = the BFF, under recorded consent.

## What tessera does today

Read at `648cd97`. Only facts that decide between the routes are listed.

- **Grants.** `GrantType` permits authorization code, client credentials and refresh token, and excludes token exchange by design (`dom/client/grant/GrantType.java:19-20`). `/token` dispatches on grant-type string literals (`rest/TokenResource.java:64-66,127,143,153,170-172`), so ADR-IAM-007 D7's guard 0 is not built.
- **No `act` anywhere.** No main-code path writes an `act` claim. The access-token claims carry `cnf` when bound (`dom/authcode/IssuedTokenClaims.java:107`) and the realm claims on every token (`:225-233`, commit `2291c0e`). A client has no agent or delegated marker (`dom/client/ConfidentialClient.java:46`).
- **Per-resource audience is built.** `/authorize` takes repeated `resource` (`rest/AuthorizeResource.java:113,174-177`). At the code grant, rule A1 picks one audience from the grant's set and the client's `user_audiences` (`api/TokenService.java:232-254`). At refresh, rule A2 picks one from the family's `granted_resources`, checked before rotation (`api/RefreshService.java:209-218,312-320`). The columns are `oauth_client.user_audiences` and `refresh_token_family.granted_resources` (`mig/V19__per_resource_audience.sql`). So a refresh naming one `resource` already yields a token for that one API.
- **Binding.** At the code grant a public client must send a DPoP proof; a confidential client is bound only by a certificate, or receives an unbound Bearer token when `require-sender-constraint` is off (`api/TokenService.java:300-333`). A refresh mints an unbound token without scope (`api/RefreshService.java:322-336`). Both are the open work of ADR-IAM-009 D1 and D2.
- **Client authentication.** A client assertion (`private_key_jwt`) is accepted only on `client_credentials` (`rest/TokenResource.java:122-125`), so a key-authenticated BFF cannot sign users in or refresh today.
- **Consent.** `/authorize` issues no code without stored consent for the requested scopes (`api/AuthorizationService.java:76`). Consent is one row per `(user, client)` with a scope set (`mig/V3__iam_core_entities.sql:80-90`); it has no resources, depth or expiry, which ADR-IAM-007 D4's delegation grant adds.
- **Introspection** echoes `iss`, `aud`, `cnf` and the true `token_type` and answers per audience (commit `3bffeaf`); it has no `act` to echo yet.
- **Lineage** does not exist: no table, port or service records tokens.

## Route A: the BFF is a delegated client from the first hop

**How it works.** The BFF is registered as an agent in ADR-IAM-007's sense, authenticating by key (`private_key_jwt`) with sender constraint `dpop`, and with the APIs it calls in `user_audiences`. The user signs in through the BFF with the authorization-code flow, with `resource` naming those APIs. The consent screen is ADR-IAM-007 D4's delegation grant: the BFF, the APIs, the scopes, depth 1, no sub-agents, and an expiry. The access token that comes back has `sub` = the user, `act` = `{iss: <realm issuer>, sub: <BFF client id>}` with the hop's levels, one `aud`, `cnf.jkt`, and the realm claims; tessera records it in lineage. If the BFF calls one API, that token is already the token it forwards, and no further request is needed. If it calls several, it refreshes once per API per access-token lifetime, naming that API in `resource`; each refresh proves the family's DPoP key (ADR-IAM-009 D2) and re-emits `act` (ADR-IAM-007 D2 consequence 4). Withdrawing the grant refuses the next refresh, and lineage deactivates the recorded tokens.

**What it changes in the accepted record.** Nothing in D1 to D7 is reversed: D2 already names "the authorization-code flow for a client registered as an agent, whose token already carries `act`" as the first way a chain grows. Three points are implicit today and should be written down: that a client registered as an agent authenticates by key on the code and refresh grants (the record's floor names a key-authenticated actor, but D7's registration rule is written for the exchange grant only); that hop-1 issuance has its own gate, separate from the exchange grant's, because D6's rollout paragraph speaks only of the grant; and that a refresh of a hop-1 family is refused after its grant's expiry or withdrawal. The amendment says these.

**Standards.**
- RFC 8693: §4.1 defines `act` as a JWT claim, and §4 says the claims are defined for JWTs generally, not only for tokens an exchange issued. §1.1 describes delegation as A keeping its own identity while acting for B, "In a sense, A is an agent for B", which is what a BFF calling an API for a user does. Issuing a composite token is "at the discretion of the authorization server and applicable policy" (§1.1). Route A uses the claim without the grant.
- RFC 8707: §2.2 lets a refresh request name a subset of the originally granted resources, and says the refresh token stays bound to the full original grant. That is exactly rule A2, already built.
- RFC 9449: §5 requires a proof on every token request, the refresh grant included; §7 requires a proof with `ath` on every request to a protected resource. The BFF sends both. A Quarkus OIDC back end was measured sending the token-endpoint proofs through `OidcRequestFilter` (research note of 2026-11-19); proofs to the APIs need the BFF's own client filter in either route.
- Browser-based apps, draft 27: the BFF "interacts with the authorization server as a confidential OAuth client", obtains tokens with the code flow, refreshes with client authentication (§6.1, §6.1.2.2), and the draft names key-based client authentication and sender-constrained tokens as the BFF's advanced security (§6.1.3.7). Token exchange appears nowhere in the BFF pattern. Route A is the pattern unchanged, plus `resource`.
- FAPI 2.0 Security Profile (Final): confidential clients only, sender-constrained access tokens only, `private_key_jwt` or mTLS client authentication, and no refresh rotation (§5.3.2.1), with PAR and PKCE on the code flow (§5.3.2.2). Route A stays inside the code and refresh flows the profile was analysed for (§5.1.2); `act` is an extra access-token claim, which the profile does not constrain.
- OIDC Core: the ID token's `aud` contains the client (§2) and is unchanged; a refresh authenticates with the client's registered method and may return an ID token with the same `iss`, `sub` and `aud` (§12.1, §12.2). Nothing in OIDC Core constrains the access token's content.

**The stock-client test.** A stock OIDC library configured with only the issuer URL signs in and refreshes as it does today. Route A adds two standard things to what it sends: `resource` (RFC 8707) and a DPoP proof (RFC 9449), and a third under key authentication, a `private_key_jwt` assertion (OIDC Core §9). The token it gets back is still an RFC 9068 JWT, with one more registered claim. No tessera-specific parameter or claim is involved, and the API reads the tenant from `realm_tenant` as on every tessera token.

**Consent and UX.** ADR-IAM-004 D1 already asks every client's users for consent, with no first-party exemption, so route A adds no new screen. It changes what the screen says: the BFF is named as acting for the user at the listed APIs until an expiry. ADR-IAM-007 D4 makes that expiry mandatory (default 30 days, never open-ended), so a user is asked again at the latest when the grant expires, where today a consent row lasts until the scopes change. Adding an API later also asks again, because an audience registered later never enters an existing family (ADR-IAM-009 D3, rule A2) and changing a grant dimension asks again (ADR-IAM-007 D4).

**Refresh.** One family per user session holds the binding, the granted resources and the grant. Under `standard` every refresh rotates (ADR-IAM-010 D5), so a BFF calling several APIs refreshes several times per access-token lifetime and must serialise refreshes within one session, as it must already for one; the reuse grace covers a race. Under `fapi2` nothing rotates. Each issued token is a lineage row, so the lineage write rate is (sessions × APIs) per access-token lifetime.

**Threat rows.** No row's text changes; rows that were written for the exchange become reachable through the code and refresh grants, and each needs a test on that path, not only the planned `TokenExchangeFlowTest` cases. Row 18: the basis is the hop-1 grant; a code or refresh for a delegated client without a live grant is refused. Row 19: every token minted for a delegated client carries `act`, which the type for that token enforces. Row 20: a refresh naming a resource outside `granted_resources`, or a wider scope, is refused (rule A2 and ADR-IAM-009 D2; `ResourceIndicatorFlowTest` and `RefreshAudienceTest` cover the audience half today). Row 21: no hop-1 token or family outlives the grant. Row 23: the hop-1 token and its refreshes are DPoP-bound with continuity. Row 24: `act` is built by tessera from the key-authenticated client. Row 25: hop-1 tokens are recorded and withdrawal cascades. Row 28: the hop's levels are stamped at hop 1. Rows 22, 26 and 27 do not apply: no chain grows beyond hop 1 and no proof is forwarded.

**What tessera builds.** Every item is already required by ADR-IAM-007 D5, D6 or D7 or by ADR-IAM-009; route A only changes the order.
1. Key authentication on the code and refresh grants: lift the `client_credentials`-only refusal (`rest/TokenResource.java:122-125`), and accept assertions at `/revoke` and `/introspect` so a key-authenticated BFF can sign a user out (ADR-IAM-007 D6).
2. DPoP for confidential clients at the code grant (`api/TokenService.java:300-333`, ADR-IAM-009 D1) and a refresh that proves the family's binding and keeps `cnf`, scope and realm (`api/RefreshService.java:322-336`, ADR-IAM-009 D2), with `dpop_jkt` at `/authorize` (ADR-IAM-007 D5).
3. The delegated-client marker on the client model (`dom/client/ConfidentialClient.java`), set through the operator's declaration (ADR-IAM-009 D5), with the rules that it requires key authentication and refuses `none`.
4. The delegation grant: the consent schema grows by resources, depth, sub-agents and expiry beside `consent` (`mig/V3__iam_core_entities.sql:80-90`), the consent page names the BFF as actor, and `/authorize` checks the grant where it checks consent today (`api/AuthorizationService.java:76`).
5. `act` at hop 1 on the code grant and on refresh: the family records the grant and the actor, the claims gain `act` with `act.iss` the realm's issuer (which waits for the realm registry's opaque ids, ADR-IAM-011), and a refresh after the grant's expiry or withdrawal is `invalid_grant`.
6. The lineage store for hop-1 tokens: record each token with its grant and family, deactivate on withdrawal, and fail closed at introspection, which also echoes `act` (ADR-IAM-007 D6, D6 consequence 2).
7. A bound on the hop-1 access-token lifetime, which D6 consequence 1 relies on, and the existing DPoP age and skew bounds.
What route A does not need: the `TokenExchange` member of `GrantType`, D7's dispatch guard for it, the exchange policy of D3, the forwarded-proof store of `exchange.intermediary`, and the hand-off.

## Route B: the BFF exchanges its own sign-in token

**How it works.** The BFF is an ordinary confidential client. Its sign-in token has `sub` = the user, no `act`, and `aud` = its own URL. For each API it calls, it sends an RFC 8693 request with that token as `subject_token`, `resource` naming the API, its client assertion and a DPoP proof for the subject token's `cnf`, and gets back `sub` = the user, `act` = the BFF, one `aud`, bound to the same key, with no refresh token (ADR-IAM-007 D3). When the sign-in token is refreshed, the BFF exchanges again, since an exchanged token never outlives its subject token.

**What it changes in the accepted record.** D2's consequence 1 must admit a new kind of subject token: a code- or refresh-grant access token without `act`, issued to the client now presenting it, for a client registered for this use, and recorded in lineage as a root. This is the autonomous-root rule of 2026-10-30 extended to a person's sign-in token. D6 must record those roots. D4's basis must be checked on a token that names no actor. And D7's whole guard set must ship, because the exchange grant is enabled for the first time.

**Standards.**
- RFC 8693: permitted, since who may exchange what is the authorization server's policy (§1.1, §2.1). But its own picture of delegation is a resource server A calling a back end C for a user B with a token A received (§1.1), which is ADR-IAM-007's intermediary case, not a client re-minting its own token with an annotation. §2.1 also notes that an exchange "does not create a tight linkage between the input and output tokens", so the revocation tessera needs comes from lineage, not from the protocol.
- RFC 8707 and RFC 9449: as route A, on one more request type (§5 covers extension grants).
- Browser-based apps, draft 27: not described by the BFF pattern, which obtains its tokens from the code and refresh grants.
- FAPI 2.0: the exchange is a token-issuing path outside the flows the profile defines and analyses (§5.1.2). Under a `fapi2` tenant, tessera would offer a second way to mint the same user's tokens that the profile's analysis does not cover.
- OIDC Core: unaffected, as in route A.

**The stock-client test.** Stock OIDC relying-party libraries sign in and refresh; an RFC 8693 request with a DPoP proof for the subject token is extra code or an extra library in the BFF. Whether the library this deployment uses offers it was not checked.

**Consent and UX.** The same as route A. The exchange must rest on a delegation basis (D4), and the only time a person can give it is the sign-in consent, so the screen and its expiry are the same. A route B that skipped the grant and treated the ADR-IAM-004 consent plus the operator's audience list as the basis would make client registration the authority to act, which threat row 18 refuses ("Client authentication alone is never a basis"), and would reintroduce the first-party exemption ADR-IAM-004 rejected.

**Refresh.** One refresh of the sign-in token per lifetime, plus one exchange per API, each a lineage row. Fewer rotations under `standard` than route A when several APIs are called; the same under `fapi2`, which does not rotate.

**Threat rows.** Row 24 changes: the subject-token admission rule, written so that only tokens already carrying `act` enter an exchange, admits tokens without `act`. Row 19 holds for the output but gains a condition: the BFF's sign-in token is itself a token for the user with no `act`, so if `user_audiences` ever lists an API, the BFF can get an impersonation-shaped token for that API straight from the code or refresh grant. Route B's safety then rests on the registration keeping the BFF's own URL as its only user audience, where route A makes every token the BFF holds carry `act` by construction. Rows 18, 21 and 25 extend to the new root kind. Rows 20, 23 and 28 apply as written. The exchange grant also brings every row the accepted record pins on its enabling change (D7 guard 5).

**What tessera builds.** Everything route A builds except the hop-1 `act` and the delegated-client marker, plus: the `TokenExchange` member and dispatch through the type (D7 guards 0 and 3), the registration invariant and database check (guard 1), the off-by-default switch (guard 2), the one exchange policy with its refusal tests (guard 4), the exchanged-token type, the new root kind in lineage, and every rollout prerequisite of D6 for the grant: lifetime caps, DPoP age and skew caps, the certificate trust switch, the closure of `require-sender-constraint=false`, the global `private_key_jwt` spent set and the shared replay stores.

## Trade-offs

| | Route A: delegated client at hop 1 | Route B: exchange of the BFF's own token |
|---|---|---|
| Change to ADR-IAM-007 | Clarifying amendment; D1 to D7 stand | D2 consequence 1 reversed for a new root kind; D4, D6 extended; first enablement of the grant |
| Requests per API per access-token lifetime | None for one API; one refresh per API for several | One exchange per API, plus the refresh |
| Tokens without `act` the BFF can hold | None, by construction | Its sign-in tokens; safe only while its audience list holds only its own URL |
| BFF client code | Standard: `resource`, DPoP, `private_key_jwt` | Standard plus an RFC 8693 client with a subject-token proof |
| Browser-based-apps BFF pattern | Matches it | Outside it |
| FAPI 2.0 | Inside the analysed code and refresh flows | Adds an issuing path outside them |
| Consent and UX | Delegation grant at sign-in; asked again at expiry | The same |
| Lineage writes | One per token (sessions × APIs per lifetime) | One per exchanged token, plus roots |
| Threat rows that change text | None; tests move to the code and refresh path | 24 changes; 19 gains a registration condition; 18, 21, 25 extend |
| Tessera work before the BFF gets its token | Key auth on code/refresh, DPoP for confidential clients, refresh binding, delegated marker, grant and consent page, hop-1 `act`, hop-1 lineage, lifetime bound | All of route A's except hop-1 `act` and the marker, plus the exchange grant, its guards and all of D6's rollout prerequisites |

The one real cost of route A is that a BFF calling several APIs refreshes once per API, which under `standard` means more rotations. It is bounded and needs no new mechanism. If it ever matters, ADR-IAM-007 D2's same-actor exchange, which is already accepted, lets the BFF exchange its hop-1 token for another API once the grant ships: route A plus the accepted record gives everything route B gives, without admitting tokens that carry no `act`.

## Recommendation

Route A. Register the BFF as a delegated client: it authenticates by key, its tokens are DPoP-bound, it signs users in under a delegation grant with an expiry, and every token it holds carries `act` naming it. It reaches each API by naming it in `resource` at sign-in and at refresh. No exchange grant is enabled for it. Record this as a Proposed amendment to ADR-IAM-007 that makes explicit the three rules the accepted text leaves implicit (key authentication for a delegated client on the code and refresh grants, a gate for hop-1 issuance of its own, refresh refused once the grant ends), and records route B as rejected with the condition that would reopen it.

Reopen route B if a deployment needs one client to hold tokens without `act` for some APIs and with `act` for others, or if a BFF library is found that can perform an RFC 8693 exchange but cannot send `resource` on refresh.

## What this note could not verify

- Whether a stock BFF library can hold one access token per API from one refresh token and send `resource` on refresh. The Quarkus OIDC note measured DPoP on code and refresh, not `resource`, and its token propagation forwards one token per session.
- Whether that library offers an RFC 8693 client (route B's cost).
- The rate and storage cost of lineage rows under real traffic; neither route was built or measured.
- The consent page's wording for a BFF, which belongs to the delegation-grant work.

## Sources

Every source below was read on 2026-12-09 in its published text.

| Source | Version read | Sections used |
|---|---|---|
| RFC 8693, OAuth 2.0 Token Exchange | rfc-editor.org plain text, January 2020 | §1.1, §2.1, §4, §4.1, §4.4, §5 |
| RFC 8707, Resource Indicators for OAuth 2.0 | rfc-editor.org plain text, February 2020 | §2.2 |
| RFC 9449, OAuth 2.0 Demonstrating Proof of Possession (DPoP) | rfc-editor.org plain text, September 2023 | §5, §7, §11.11 |
| RFC 9068, JWT Profile for OAuth 2.0 Access Tokens | rfc-editor.org plain text, October 2021 | §2.2 (`client_id`) |
| RFC 9700, Best Current Practice for OAuth 2.0 Security | rfc-editor.org plain text, January 2025 | §2.2.1 |
| OAuth 2.0 for Browser-Based Applications | draft-ietf-oauth-browser-based-apps revision 27, dated 6 July 2026 (latest revision on the IETF datatracker on the reading date) | §6, §6.1, §6.1.1, §6.1.2.1, §6.1.2.2, §6.1.3.5, §6.1.3.6, §6.1.3.7 |
| FAPI 2.0 Security Profile | OpenID Foundation Final, published 22 February 2025 | §5.1.2, §5.3.2.1, §5.3.2.2, §5.3.4 |
| OpenID Connect Core 1.0 | incorporating errata set 2, 15 December 2023 | §2 (`aud`), §9, §12.1, §12.2 |
| Tessera source | `main` at `648cd97` | files cited above |
| Tessera records | ADR-IAM-004, 007, 009, 010, 011; the two agent-delegation design notes; the Quarkus OIDC DPoP note; the threat model | as cited |
