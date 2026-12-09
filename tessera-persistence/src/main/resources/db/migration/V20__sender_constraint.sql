-- V20 — a client's sender-constraint mode, required (ADR-IAM-009 D1).
--
-- oauth_client.sender_constraint is how the client's access tokens are bound: 'dpop' (RFC 9449),
-- 'mtls' (RFC 8705) or 'none'. It replaces the deployment-wide switch that decided this for every
-- client at once. Not null, with no default in the database: a value nobody chose is how one
-- relying party's relaxation spread to every other.
--
-- Every existing client gets the value ADR-IAM-009 D4 names: 'mtls' for a client that
-- authenticates by mTLS, the only mode it may hold, and 'dpop' for every other, the strictest mode
-- usable on every deployment. A client that cannot prove possession then fails closed until the
-- operator decides. 'none' is never set here: only an operator declares it.
--
-- The CHECK constraints repeat the write refusals of ADR-IAM-009 (under its rule table), so a raw
-- SQL write cannot store what the application would refuse: 'mtls' or 'none' for a public client,
-- 'dpop' or 'none' for an mTLS-authenticated client, and 'none' for a workload-identity client.
-- What depends on the deployment or the tenant's profile ('mtls' where certificates are not
-- believed, 'none' where unbound clients are not allowed or under fapi2) is checked again at use.
--
-- Row-level security is lifted only inside this migration's transaction, because the update
-- crosses every tenant (as V14 does). A row the update missed fails the NOT NULL, which stops the
-- migration.
ALTER TABLE oauth_client ADD COLUMN sender_constraint VARCHAR(8);

ALTER TABLE oauth_client NO FORCE ROW LEVEL SECURITY;
UPDATE oauth_client
   SET sender_constraint = CASE WHEN auth_method = 'MTLS' THEN 'mtls' ELSE 'dpop' END;
ALTER TABLE oauth_client FORCE ROW LEVEL SECURITY;

ALTER TABLE oauth_client ALTER COLUMN sender_constraint SET NOT NULL;

ALTER TABLE oauth_client
    ADD CONSTRAINT ck_oauth_client_sender_constraint_known
        CHECK (sender_constraint IN ('dpop', 'mtls', 'none')),
    ADD CONSTRAINT ck_oauth_client_public_sender_constraint
        CHECK (client_type <> 'PUBLIC' OR sender_constraint = 'dpop'),
    ADD CONSTRAINT ck_oauth_client_mtls_sender_constraint
        CHECK (auth_method IS DISTINCT FROM 'MTLS' OR sender_constraint = 'mtls'),
    ADD CONSTRAINT ck_oauth_client_workload_sender_constraint
        CHECK (auth_method IS DISTINCT FROM 'WORKLOAD_IDENTITY' OR sender_constraint <> 'none');

COMMENT ON COLUMN oauth_client.sender_constraint IS
    'How the client''s access tokens are bound: dpop, mtls or none (ADR-IAM-009 D1); required, no default.';
