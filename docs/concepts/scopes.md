# Scopes: installation, realm and client

## The problem

Scopes say what a client may ask for. In a multi-tenant server one list is too coarse:

- an installation offers some scopes and not others;
- a realm may serve only some of them;
- each client is registered for fewer still.

A scope the realm does not serve must be refused even if a client is registered for it. A claim that belongs to a scope the realm has since withdrawn must stop being released. Discovery must publish what is actually served.

## The standards

- **RFC 6749 §3.3** defines the scope token. §4.1.2.1 (redirected error at `/authorize`) and §5.2 (`/token`) define `invalid_scope`.
- **OpenID Connect Core 1.0 §5.4**: the `profile` and `email` scopes release named claims. §3.1.2.1 covers `openid`.
- **OpenID Connect Discovery 1.0 §3** and **RFC 8414 §2**: `scopes_supported`.
- **RFC 7591 §3.2.2**: metadata a server does not accept is refused (`invalid_client_metadata`). The declaration follows that model at startup.

## How tessera applies it (Built)

The decision is [ADR-IAM-010](../adr/ADR-IAM-010-security-floor-and-tenant-profiles.md) D2, "A realm's scope catalogue", with the declaration's part in [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D5.

**Three levels, each narrowing the one above:**

| Level | Where it lives | When not set |
|---|---|---|
| Installation | `iam.oidc.scopes-offered` (`TESSERA_SCOPES_OFFERED`). Scope tokens, which must include `openid`. A value that is not a scope token, or a list without `openid`, refuses to boot | Narrows nothing |
| Realm | The tenant registry's `scopes` column (migration `V22__tenant_scope_catalogue.sql`), written only by the [operator's declaration](operator-declaration.md). It must include `openid` and lie within the installation's set | Narrows nothing |
| Client | `user_scopes` for tokens for a person (migration `V15__oauth_client_user_scopes.sql`). `allowed_scopes` for `client_credentials` | Not applicable: the registration is always the bound |

`RealmScopes` (`tessera-api/src/main/java/dev/tessera/iam/application/RealmScopes.java`) composes installation ∩ realm. The client's registration narrows that once more, so **a requested scope must lie in installation ∩ realm ∩ client.** A tenant missing from the registry gets the installation's set. Such a tenant gets no token anyway (`TenantAdmission`). The catalogue type is `ScopeCatalogue` (`tessera-domain/src/main/java/dev/tessera/iam/domain/tenancy/ScopeCatalogue.java`).

**`invalid_scope` at `/authorize`** (`ClientRequestCheck`). The scope check runs once the redirect URI is known to be the client's, so both refusals are redirected to the client:

- a scope other than `openid` that the client is not registered for: "a requested scope is not registered for this client";
- a scope the realm does not serve, even if the client is registered for it, `openid` included: "a requested scope is not served in this realm".

A person is never asked to consent to a scope the client may not have.

**`invalid_scope` at `/token` for `client_credentials`** (`ClientCredentialsService`). The request is checked against the client's `allowed_scopes` and then against installation ∩ realm. With no `scope` requested, the client's registered `allowed_scopes` are used, and they must also be served in the realm.

**The claim filter.** The ID token (on the code and refresh grants) and the UserInfo response release the claims of a granted scope only while the realm **still** offers that scope, checked when the token is minted or the endpoint is called (`ProfileClaims.released`). Under `email`, that is `email` and `email_verified`. Under `profile`, it is `name`. Each is released only when the user has a value. A scope narrowed away after the grant releases nothing.

**Discovery.** `scopes_supported` is installation ∩ realm with a fixed tenant, where the one realm owns the document. In multi-tenant mode, where one document serves every realm, it is the installation's set (`DiscoveryResource`). Where no level declares a catalogue, discovery publishes `ScopeCatalogue.SERVER_DEFAULT`: `openid`, `profile`, `email`.

## Operator settings

| Setting | Effect |
|---|---|
| `iam.oidc.scopes-offered` (`TESSERA_SCOPES_OFFERED`), e.g. `openid,profile,email,orders.read` | The installation's set. Unset offers what the server always has and narrows nothing |
| A tenant's `scopes` in the [declaration](operator-declaration.md) | The realm's catalogue, or `null` for none. Startup fails if the catalogue holds a scope the installation does not offer, or leaves out a scope one of the realm's clients holds |
| `iam.bootstrap.client.user-scopes` (`TESSERA_BOOTSTRAP_CLIENT_USER_SCOPES`) | The scopes the first-boot client may request for a person |
| A created client's `scopes` in the declaration | Its `allowed_scopes`. Each must lie within installation ∩ realm, or startup fails |

A declared catalogue must list every scope its clients use, including `offline_access` for clients that need refresh tokens, because a scope outside the catalogue is refused even when the client holds it.

## What a client must do

- Request only scopes it is registered for and that the realm serves. Read `scopes_supported` from discovery: with a fixed tenant it is exact, and in multi-tenant mode it is an upper bound.
- Handle `invalid_scope` as a configuration error, not a transient one.
- Expect a claim to disappear from new ID tokens and from `/userinfo` if the operator withdraws its scope, even within an existing grant.
