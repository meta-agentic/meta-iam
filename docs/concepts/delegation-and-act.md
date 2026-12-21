# Delegated clients and `act`

**Status: Decided, not built.** Nothing on this page is in the code today. The token-exchange grant is excluded at compile time: `GrantType` permits only `AuthorizationCode`, `ClientCredentials` and `RefreshToken` (`tessera-domain/src/main/java/dev/tessera/iam/domain/client/grant/GrantType.java`). No token carries `act`, there is no lineage store, and there is no marker for a client named as actor. This page explains the decided design so that integrators can plan for it. Do not build against it yet.

## The problem

An API that receives a token for a person, issued to some client, cannot tell whether the person's own application presented it or a server acting for the person. Some APIs need that distinction to authorize correctly:

- an agent that does work for a person;
- a chain of agents handing work to one another;
- a back-end-for-frontend (BFF) that forwards a browser's calls.

The token should then name both: the person in `sub`, and the party acting in `act`. That party must be one that cannot simply be impersonated, every hop must narrow what it can do, and every such token must be bound and revocable.

## The standards

- **RFC 8693**, OAuth 2.0 Token Exchange: the exchange grant, `subject_token`, `actor_token`, and the `act` claim. §4.1 says claims inside `act` describe only the actor's identity, and a consumer applying policy must consider only the top-level claims and the current actor.
- **The agent delegation profile** that tessera follows: [agent delegation profile](../research/agent-delegation-profile.md) and [agent delegation decisions](../research/agent-delegation-decisions.md). It covers actor identity, attenuation, binding, revocation through lineage, and hand-offs.
- **RFC 10017** (BCP 212, OAuth 2.0 for Browser-Based Applications) §6.1, the BFF pattern.
- **RFC 8707** (`resource`), **RFC 9449** (DPoP) and **RFC 9700 §2.2.1** (sender constraint).

## How tessera will apply it

The decision is [ADR-IAM-007](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md), Accepted, and its [Amendment 1](../adr/ADR-IAM-007-token-exchange-and-agent-delegation-profile.md#amendment-1-accepted--a-back-end-for-frontend-is-a-delegated-client-from-the-first-hop), Accepted on 2026-12-09.

**The actor is the key-authenticated client (D1).** The actor of an exchange is the client that authenticates the request at `/token`, by `private_key_jwt` or a workload credential that carries a key or comes from an issuer that enforces single use. A client secret is not accepted, and a public client cannot use the grant. Tessera never issues a separate actor token.

**A chain is nested `act` (D2).** `sub` stays the person, or the root client for an autonomous chain. Each hop adds one `act` layer naming its actor by `iss` and `sub`. A chain grows in three ways:

- **the first hop:** the code flow for a client registered as an agent, whose token already carries `act`;
- **a same-actor exchange:** the actor exchanges its own token for another resource within its grant;
- **a hand-off:** a narrower right passed to a named sub-agent through a one-time hand-off token.

A subject token is accepted only if tessera issued it, it is active, it belongs to the request's realm, and it is recorded in lineage. A token without `act` that is not recorded is never a subject token (D2 consequence 1). A resource server authorizes the pair of `sub` and the outermost `act.sub`, never `sub` alone.

**Every hop narrows (D3), and every delegated token is bound (D5).** Every token carrying `act`, and every subject token, carries `cnf`. A refresh on these paths is never `Bearer`, and introspection reports `act`, `cnf` and the true `token_type`.

**Revocation through lineage (D6).** Every token carrying `act` is recorded with its parent, root, grant and refresh family. Revoking a node revokes its subtree, and the active check fails closed. The exchange grant stays disabled until the lineage store and its prerequisites ship (D6, "Rollout").

```mermaid
sequenceDiagram
    autonumber
    participant P as Person (browser)
    participant AG as Agent client (key-authenticated, dpop)
    participant T as tessera
    participant L as Lineage store
    participant R as API
    Note over P,R: Decided in ADR-IAM-007, not built
    P->>T: sign in and grant delegation to AG (code flow, resource)
    AG->>T: POST /token (code, private_key_jwt assertion, DPoP proof)
    T->>L: record the hop-1 token (grant, family, actor)
    T->>AG: access token, sub = person, act = AG, cnf.jkt
    AG->>T: token exchange, subject_token = its own token, resource = R, proof for its cnf
    T->>L: check the subject token is recorded and active, record the new token
    T->>AG: token for R, sub = person, act = AG, bound to the same key
    AG->>R: Authorization DPoP plus proof with ath
    R->>R: authorize the pair (sub, act.sub), check cnf
```

### A back-end-for-frontend named in `act` (Amendment 1)

**M1.** A BFF whose calls must carry `act` naming itself is registered as an agent. That is a marker on the client model, whose name is open item 1 (`named_actor` is recommended). Its tokens carry `act` **from the first hop**, under a delegation grant the person gives at sign-in. It reaches each API by naming it in `resource` at `/authorize` and on the code and refresh grants, through ADR-IAM-009's audience rules A1 and A2 (built today, see [Audiences](audiences-and-resource-indicators.md)). It needs **no token exchange**. A marked client is refused `client_credentials`, at write and by a database `CHECK`, because such a token names no person and would be a token it holds without `act`.

**M2.** A marked client authenticates by key on the code and refresh grants, never by secret. Its assertion names its DPoP key (`client-attested-key`), and it is bound by `dpop` only.

**M3.** No first-hop token carrying `act` is issued until nine prerequisites ship. Among them:

- the lineage store;
- the delegation grant and its consent page;
- DPoP and binding on refresh ([Refresh tokens](refresh-tokens.md));
- key authentication on the code and refresh grants;
- a DPoP `jti` store shared across instances;
- the realm's opaque id ([Realms](realms-and-issuer.md)).

The marker cannot be stored before then.

**M4.** A hop-1 family records its grant. A refresh after the grant expires or is withdrawn is `invalid_grant`. A hop-1 access token lives at most 15 minutes, and setting or clearing the marker moves the client's `grants_valid_after`.

**M5.** The current hop's assurance levels go in one top-level claim (provisionally `actor_assurance`), not inside `act`, because RFC 8693 §4.1 tells resource servers to ignore claims inside `act` for policy.

### Why token exchange is not the route for a BFF

The comparison is [BFF delegation: two routes compared](../research/bff-delegation-route-comparison.md). The amendment rejects "route B", where a BFF registered as an ordinary client exchanges its own sign-in token, which has no `act`, for one that names it. Its reasons:

1. **It reverses D2 consequence 1** for a new kind of recorded root. Only tokens that already carry `act` should ever enter an exchange.
2. **The BFF would hold tokens for the user without `act`**, whose safety would rest on an audience list naming only its own URL.
3. **It adds an issuing path outside the RFC 10017 BFF pattern** and outside the flows FAPI 2.0 has analysed. Route A stays inside the code flow, adding only the standard `resource` and DPoP parameters.
4. **It needs the whole exchange grant and D6's rollout first**, and gives nothing that M1 and D2's same-actor exchange do not.

The amendment reopens route B only if a deployment needs one client to hold tokens without `act` for some APIs.

## Operator settings

None exist yet. ADR-IAM-007 defines the configuration points the grant will have (`exchange.actor-proof`, `handoff.redeemer-binding`, `exchange.intermediary`), each with ordered states that never fall below the floor. The marker will be set only through the [operator's declaration](operator-declaration.md), and recorded in `security_history`. None of these appears in `application.properties` today.

## What a client must do

**Today:**

- A BFF is an ordinary confidential client on the code flow. On `dpop`, the default, it must send DPoP proofs ([Quarkus OIDC and DPoP on the code flow](../research/quarkus-oidc-dpop-code-flow-2026-11.md)).
- It reaches each API with `resource`, one API per token.
- Its tokens carry no `act`.
- An agent that acts for itself uses `client_credentials` with `private_key_jwt` or a workload identity.

**Once Amendment 1 ships:**

- A BFF that must be named as actor authenticates by key and binds with DPoP.
- It takes the `resource` for each outbound call from a fixed allow-list of routes, never from the incoming request (M1 consequence 4).
- It serialises refreshes within one session under `standard` rotation, unless a reuse grace is configured.

**A resource server**, once `act` exists:

- authorizes the pair of `sub` and the outermost `act.sub`;
- checks proof of possession against the top-level `cnf`;
- refuses a token that has `act` but no `cnf`.
