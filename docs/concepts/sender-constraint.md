# Sender-constrained tokens

## The problem

A plain bearer access token works for anyone who holds it. A token that leaks from a log, a proxy, a browser extension or a compromised resource server can be replayed against every API that accepts it, until it expires. A sender-constrained token is bound to a key the legitimate client holds, so a stolen copy is useless without that key.

## The standards

- **DPoP**, RFC 9449. The client signs a short-lived proof JWT with its own key for every request. The authorization server binds the token to that key's thumbprint (`cnf.jkt`), and the token is presented as `Authorization: DPoP <token>` together with a fresh proof.
- **Mutual-TLS certificate-bound tokens**, RFC 8705 §3. The token is bound to the thumbprint of the client's TLS certificate (`cnf["x5t#S256"]`), and the resource server checks it against the certificate on the connection.
- **RFC 9700** (OAuth 2.0 Security Best Current Practice) §2.2 and §4.10 recommend sender-constrained access tokens and describe both mechanisms.

## How tessera applies it

**The mode is per client, and the client's mode decides, never the request.** Each client has a `sender_constraint` column (`dpop`, `mtls` or `none`), added by migration `V20__sender_constraint.sql` and never null. One pure function, `SenderBinding.decide` (`tessera-domain/src/main/java/dev/tessera/iam/domain/client/SenderBinding.java`), turns the tenant's profile, the client, what the deployment believes and what the request presented into a decision:

| Client mode | Request must present | Token | Refusal |
|---|---|---|---|
| `dpop` (the default, and the only mode a public client can have) | A valid DPoP proof. A certificate is ignored | `cnf.jkt`, `token_type` `DPoP` | No proof or an invalid proof: `invalid_dpop_proof` |
| `mtls` | A client certificate the deployment believes. A DPoP proof is ignored | `cnf["x5t#S256"]`, `token_type` `Bearer` | Certificate not believed on this deployment: `invalid_client`. No certificate: `invalid_request` |
| `none` | Nothing. A proof is ignored | Unbound, `Bearer` | Refused with `invalid_client` unless all of these hold: the client is confidential and its registration permits `none`, the tenant is on `standard`, and the deployment allows unbound clients |

The authorization-code grant (`TokenService`) and the `client_credentials` grant (`ClientCredentialsService`) both ask this function, through `SenderConstraintResolver`, before they mint. So the two grants cannot disagree. **The refresh grant does not ask it yet.** See [Refresh tokens](refresh-tokens.md).

**The DPoP proof.** `NimbusDpopProofValidator` (`tessera-rest/src/main/java/dev/tessera/iam/adapter/rest/token/NimbusDpopProofValidator.java`) runs the RFC 9449 §4.3 checks: `typ`, `alg`, the embedded public `jwk`, the signature, `htm` and `htu`, `iat` freshness, and a single-use `jti`. Every failure gives the same answer. Only `ES256` is accepted, and discovery advertises exactly that (`dpop_signing_alg_values_supported`). Spent `jti`s are kept in an in-process map for the acceptance window, which is a single-node store. A store shared across instances is *Decided, not built* ([ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D4). There is no DPoP server nonce.

**The client certificate.** Tessera does not terminate mutual TLS itself. It reads the certificate from the `X-Client-Certificate` header, set by an edge that terminates mTLS, and only when the deployment believes that header. `SenderBinding.certificatesBelieved` is true exactly when `iam.client-certificate.trust-header` is on **and** the deployment is not single-tenant (`TrustedClientCertificate`). An `mtls` client anywhere else gets `invalid_client`. Discovery advertises `tls_client_certificate_bound_access_tokens` only where certificates are believed.

**Counting unbound tokens.** Each unbound issuance on the code flow and `client_credentials` is counted in the metric `iam.token.sender_constraint` with reason `unbound_issued`. A refused `mtls` client is counted as `certificate_not_believed`.

The decision record is [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md): its rule table and D1 (the mode is per client), and open items 1 (where TLS terminates) and 5 (a back-end-for-frontend that sends DPoP proofs).

### A sign-in with DPoP, step by step (Built, except where marked)

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant C as Client (dpop)
    participant T as tessera
    participant A as API (resource server)
    C->>C: generate a DPoP key pair and a PKCE verifier
    C->>B: redirect to /authorize (code_challenge S256, resource, state, nonce)
    B->>T: GET /authorize
    T->>B: 303 to /signin (request parked, tessera_authz cookie)
    B->>T: POST /signin (username, password)
    T->>B: 303 to redirect_uri with code, state, iss
    B->>C: code, state, iss
    C->>C: check iss equals the expected issuer
    C->>T: POST /token (code, code_verifier, client auth) with DPoP proof header
    T->>T: one-time code, exact redirect_uri, PKCE, then SenderBinding and the proof checks
    T->>C: access_token (cnf.jkt), token_type DPoP, id_token, refresh_token if offline_access
    C->>A: Authorization DPoP plus a new proof with ath (the token hash)
    A->>A: verify the token, aud, the proof, and that its key matches cnf.jkt
    Note over C,T: A refresh today returns an unbound Bearer token, see Refresh tokens
```

The order of checks at `/token` is in `TokenService`: the code is spent once, then come expiry, `client_id`, client authentication, the exact `redirect_uri` and PKCE `S256`, and only then the profile and binding checks. The `iss` parameter in step 6 is RFC 9207 (see [Discovery](discovery.md)).

## Operator settings

| Property (environment variable) | Default | Effect |
|---|---|---|
| `iam.security.allow-unbound-clients` (`TESSERA_ALLOW_UNBOUND_CLIENTS`) | `false` | When on, a confidential client registered `none` may receive `Bearer` tokens on `standard`. When off, such a client is refused with `invalid_client` |
| `iam.client-certificate.trust-header` (`TESSERA_TRUST_CLIENT_CERTIFICATE_HEADER`) | `false` | **Security-critical.** Believe `X-Client-Certificate`. Turn it on only behind an edge that terminates mutual TLS and strips any client-supplied value. Ignored in single-tenant mode |
| `iam.bootstrap.client.sender-constraint` (`TESSERA_BOOTSTRAP_CLIENT_SENDER_CONSTRAINT`) | `dpop` | The mode of the one client first boot provisions. `mtls` fails startup in single-tenant mode. `none` needs unbound clients allowed |
| `iam.dpop.proof-max-age`, `iam.dpop.clock-skew` (`DpopConfig`) | `PT1M`, `PT5S` | How old a proof's `iat` may be, and how far in the future. The first also bounds how long a spent `jti` is remembered. Neither is set in `application.properties` |
| `sender_constraint` of each client | (required) | Set by the [operator's declaration](operator-declaration.md) and recorded in `security_history` |
| `quarkus.http.cors.headers` | `authorization,content-type,dpop` | A browser client can send the `DPoP` header cross-origin to the origins listed in `TESSERA_CORS_ORIGINS` |

## What a client must do

- **On `dpop`:** hold a P-256 key pair and send a `DPoP` header with a fresh `ES256` proof on every `/token` request (RFC 9449 §4). Use a new `jti` each time, with `htm` `POST` and `htu` the token endpoint. Use the same key for the life of the grant. Present the token to APIs as `Authorization: DPoP <token>`, with a proof carrying `ath`. A confidential client on the code flow is on `dpop` unless the operator declared otherwise. That includes a back-end-for-frontend, which must send proofs itself (see [Quarkus OIDC and DPoP on the code flow](../research/quarkus-oidc-dpop-code-flow-2026-11.md)).
- **On `mtls`:** connect through the deployment's mTLS edge with the certificate registered for the client. Present the token as `Bearer` over that connection.
- **On `none`:** nothing, but expect `invalid_client` if the operator has not allowed unbound clients.
- **A resource server** checks the binding itself. It checks the DPoP proof and `ath` against `cnf.jkt`, or the connection's certificate against `cnf["x5t#S256"]`. Introspection does not check the binding for it (see [Introspection](introspection.md)).
