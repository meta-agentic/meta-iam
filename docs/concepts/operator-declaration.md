# The operator's security declaration

## The problem

The values that decide how safe a tenant is include:

- its profile and scope catalogue;
- each client's binding mode, audiences, resource identifier, and the time before which its grants are revoked.

If these are changed by hand-written SQL, nobody can see who changed what, the write refusals are bypassed, and a replica that restarts on an old configuration during a rollout can quietly undo a change. An operator also needs to register more clients than first boot provisions, such as one gateway client per tenant, without raw SQL and without ever handling a client secret.

## The standards

There is no RFC for an operator's configuration file. Two standards shape the declaration:

- **RFC 7591 §3.2.2** says client metadata the server does not accept is refused (`invalid_client_metadata`). The declaration follows the same model, and here each refusal fails startup.
- The values it writes are those of RFC 9449 / RFC 8705 (binding mode), RFC 8707 (audiences), RFC 6749 §3.3 (scopes) and RFC 7523 (client assertions for the clients it creates).

## How tessera applies it (Built)

The decision is [ADR-IAM-009](../adr/ADR-IAM-009-sender-constraint-refresh-binding-and-audience.md) D5, including "Creating a client" (amended 2026-11-15 and built 2026-12-20) and "The realm's scope catalogue" (amended 2026-12-20). The code is in `tessera-persistence/src/main/java/dev/tessera/iam/adapter/persistence/tenancy/`:

- `SecurityDeclaration` parses the file;
- `SecurityDeclarationPlanner` compares it with what is stored and decides every refusal;
- `SecurityDeclarationWriter` writes only the planned changes and the revision;
- `TenantRegistration` runs all of it at startup.

### The file

```json
{"revision": 4,
 "tenants": [{"tenant": "<uuid>", "profile": "standard", "scopes": ["openid", "orders.read", "offline_access"]}],
 "clients": [
   {"tenant": "<uuid>", "baseline": "<uuid>", "client_id": "web",
    "sender_constraint": "dpop", "user_audiences": ["https://api.example.com"],
    "resource_identifier": null, "grants_valid_after": "2026-12-09T08:00:00Z"},
   {"tenant": "<uuid>", "client_id": "gateway", "sender_constraint": "dpop",
    "auth_method": "workload_identity", "grants": ["client_credentials"],
    "scopes": ["orders.read"], "audiences": ["https://orders.example"],
    "assertion_issuer": "https://issuer.example", "assertion_subject": "gateway"}]}
```

This is the example from the `SecurityDeclaration` javadoc, with `offline_access` added to the catalogue. An entry is keyed by tenant, baseline and `client_id`. `tenant` defaults to the fixed tenant, and `baseline` to the zero baseline. Unknown fields are refused. So are the secret fields `secret`, `client_secret`, `secret_hash` and `password`: **a secret is never declared.**

### What it writes

| Entry | Writes |
|---|---|
| A tenant | Its `profile` and its scope catalogue (`scopes`, or `null` for none). It creates the tenant's registry row if it does not exist |
| An existing client | Only the fields stated, out of `sender_constraint`, `user_audiences`, `resource_identifier` and `grants_valid_after`. An explicit `null` clears `resource_identifier` and `grants_valid_after`. A list is emptied only by stating it empty. **An existing client is never replaced:** a registration value stated for it (`auth_method`, `grants`, `scopes`, `audiences`, `assertion_*`, `jwks`) must equal the stored one, or startup fails |
| A client that does not exist, with a registration | **Creates it**, in a registered tenant (registered by configuration or by the same declaration). The new client is confidential and serves `client_credentials` only. `sender_constraint` must be stated. `auth_method` is `workload_identity` (with `assertion_issuer` and `assertion_subject`) or `private_key_jwt` (with `jwks`, its public key set). Its `scopes` must lie within installation ∩ realm. A secret method and mTLS client authentication are refused |
| A client that does not exist, with no registration | A warning, because first boot may create it later |

A client the declaration does not mention is left alone.

### Refusals that fail startup

Any of these fails startup:

- an unknown field;
- `mtls` where no client certificate is believed;
- `none` where unbound clients are not allowed or the client may not have it;
- a profile below `iam.security.minimum-profile`, or one not built yet (`fapi2`);
- an audience that is not an absolute URI, or that equals the issuer;
- a scope that is not a scope token;
- a catalogue without `openid`, or one holding a scope the installation does not offer;
- a created client's scope outside its realm;
- a catalogue that leaves out a scope a client of the realm holds;
- a secret, or an authentication method that holds one.

The list is from the root README's declaration row and `SecurityDeclarationPlanner`. A refusal rolls the whole step back, because it runs in the migration transaction.

### The revision rule

The declaration carries a `revision`. The highest revision applied, and a digest of its content, are stored in `security_declaration_state` (migration `V21__security_declaration_history.sql`). That row is locked `FOR UPDATE` for the length of the step.

- **A lower revision writes nothing** and logs a warning. A replica restarting on old configuration during a rollout cannot undo a change. Going back on purpose means a new declaration with a higher revision.
- **The same revision with different content fails startup**, so two files cannot alternate under one number.
- **The same revision with the same content is applied again.** Only differences from the stored state are written, so a client created later (for example by first boot) still receives its declared values, and an unchanged deployment writes nothing.

### The `security_history` table

Every insert, update and delete of the watched columns is recorded by a database trigger, from any SQL, not only from the declaration. The trigger function is `record_security_change`, a `SECURITY DEFINER` function (V21, widened by `V22__tenant_scope_catalogue.sql`):

- **on `tenant`:** `profile` and `scopes`;
- **on `oauth_client`:** `sender_constraint`, `user_audiences`, `resource_identifier`, `grants_valid_after`, and every registration column a creation writes (`client_type`, `auth_method`, `allowed_grants`, `allowed_scopes`, `user_scopes`, `audiences`, `jwks`, `assertion_issuer`, `assertion_subject`).

Each row holds the tenant, the baseline, the client, the column, the old and new values, `changed_by` (the session's login role) and `changed_at`. The application role `iam_app` has every privilege on the table revoked, so it can neither write nor rewrite the history. This table is the durable record: the per-tenant audit log has an in-memory repository only (ADR-IAM-009 D5 consequence 2).

These changes also log at warning level: lowering a profile, declaring `none`, removing an audience, changing a mode, and moving `grants_valid_after`.

### When it runs

```mermaid
sequenceDiagram
    autonumber
    participant O as Operator
    participant S as tessera startup
    participant F as Flyway (migration role)
    participant DB as PostgreSQL
    O->>S: restart with TESSERA_SECURITY_DECLARATION_FILE
    S->>S: read and parse the file (size cap, unknown and secret fields refused)
    S->>F: migrate the schema
    F->>DB: pending migrations
    F->>S: afterMigrate callback (same connection and role)
    S->>DB: register iam.tenancy.registered-tenants and the fixed tenant
    S->>DB: lock security_declaration_state FOR UPDATE, read the revision and digest
    alt lower revision
        S->>S: warn and write nothing
    else same revision, different digest
        S->>S: refuse, and startup fails
    else apply
        S->>DB: read the registry and the declared clients
        S->>S: plan: every refusal is checked before anything is written
        S->>DB: INSERT or UPDATE tenant, UPDATE or INSERT oauth_client
        DB->>DB: record_security_change writes security_history rows
        S->>DB: store the revision and digest
    end
    Note over S,DB: any refusal rolls back the step and stops startup
```

It runs as the administrative database role, on the migration's connection, because the application role cannot write the tenant registry. The request path never holds that connection, and there is no network endpoint for any of this. **The operator is whoever controls the deployment's configuration, and a restart is the act.** It works in multi-tenant mode too, where first-boot provisioning refuses to run.

**Owed to a later change.** Applying the declared clients inside the realm-creation step of [ADR-IAM-011](../adr/ADR-IAM-011-realm-chosen-by-issuer-url.md) D5 is left to the change that builds that step.

## Operator settings

| Property (environment variable) | Default | Effect |
|---|---|---|
| `iam.security.declaration-file` (`TESSERA_SECURITY_DECLARATION_FILE`) | none | The JSON file applied at every startup. Mount it from your secret manager |
| `iam.security.declaration-max-bytes` (`TESSERA_SECURITY_DECLARATION_MAX_BYTES`) | `1048576` | A larger file refuses to boot |
| `iam.security.minimum-profile`, `iam.security.allow-unbound-clients`, `iam.client-certificate.trust-header`, `iam.oidc.scopes-offered` | (see their pages) | The limits the planner checks every declared value against |
| `iam.tenancy.registered-tenants` (`TESSERA_REGISTERED_TENANTS`) | empty | Tenants registered just before the declaration is applied |
| `quarkus.flyway.migrate-at-start` | `true` | The declaration runs as Flyway's `afterMigrate` callback |

`iam.users.declaration-file` (`TESSERA_USER_DECLARATION_FILE`) is a different file. It sets the email and name of existing users, and it never creates a user or touches a password.

## What a client must do

Nothing at runtime. A client created by the declaration has no secret. It authenticates at `/token` with `client_credentials` and a JWT client assertion:

- a `workload_identity` client presents its platform token, from an issuer the operator trusts under `iam.client-assertion.trusted-issuers.<name>.*`;
- a `private_key_jwt` client signs an assertion with the key whose public part was declared in `jwks`.

In both cases it sends its `client_id`, and a DPoP proof if its mode is `dpop`.
