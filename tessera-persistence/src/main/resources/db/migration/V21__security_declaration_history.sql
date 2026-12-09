-- V21 — the operator's audited writer (ADR-IAM-009 D5): grants_valid_after, the revision of the
-- declaration last applied, and the history of every change to what the declaration writes.
--
-- oauth_client.grants_valid_after: a refresh family created before this time is refused at
-- refresh. Nullable: no client has one until the operator declares it.
ALTER TABLE oauth_client ADD COLUMN grants_valid_after TIMESTAMPTZ;

COMMENT ON COLUMN oauth_client.grants_valid_after IS
    'A refresh family created before this time is refused at refresh; NULL for none (ADR-IAM-009 D5).';

-- The highest declaration revision applied and a digest of the content applied under it, one row.
-- A startup that declares a lower revision writes nothing, so a replica restarting on old
-- configuration cannot undo a newer declaration, and the same revision with different content is
-- refused, so two files cannot alternate under one number. The row is seeded here (revision 0, no
-- digest: nothing applied yet) so the writer's SELECT ... FOR UPDATE always locks something and two
-- instances starting together apply one after the other, never both against "no revision".
CREATE TABLE security_declaration_state (
    singleton  BOOLEAN      NOT NULL DEFAULT TRUE,
    revision   BIGINT       NOT NULL,
    digest     TEXT,
    applied_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT pk_security_declaration_state PRIMARY KEY (singleton),
    CONSTRAINT ck_security_declaration_state_singleton CHECK (singleton),
    CONSTRAINT ck_security_declaration_state_revision CHECK (revision >= 0)
);

INSERT INTO security_declaration_state (revision, digest) VALUES (0, NULL);

-- One row per column that changed: the tenant's profile, or a client's sender_constraint,
-- user_audiences, resource_identifier or grants_valid_after. Written only by the trigger below, so
-- a raw SQL write is recorded too. Not tenant-scoped (no row-level security), like the tenant
-- registry: the application role has no privilege on it at all, and SecurityHistoryIT pins that.
-- changed_by is the session's login role, which a SECURITY DEFINER function does not change. A
-- deleted client is recorded too (new_value NULL).
CREATE TABLE security_history (
    id          BIGINT       GENERATED ALWAYS AS IDENTITY,
    tenant_id   UUID         NOT NULL,
    baseline_id UUID,
    client_key  TEXT,
    column_name VARCHAR(32)  NOT NULL,
    old_value   TEXT,
    new_value   TEXT,
    changed_by  NAME         NOT NULL DEFAULT session_user,
    changed_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT pk_security_history PRIMARY KEY (id)
);

CREATE INDEX idx_security_history_tenant ON security_history (tenant_id, changed_at);

COMMENT ON TABLE security_history IS
    'Append-only history of the columns the operator declaration writes; written by trigger only (ADR-IAM-009 D5).';

-- V1's default privileges gave the application role DML on every new table; it gets none here.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'iam_app') THEN
        EXECUTE 'REVOKE ALL ON security_history, security_declaration_state FROM iam_app';
    END IF;
END $$;
REVOKE ALL ON security_history, security_declaration_state FROM PUBLIC;

-- SECURITY DEFINER, owned by the migration role that owns the history table, so the application
-- role's own writes to a client (a creation, a flush of the entity) are recorded without its holding
-- any privilege on the history.
--
-- The safe-definer idiom, because the caller is the application role, which may create temporary
-- objects (TEMPORARY is granted to PUBLIC on the database by default) and which must not be able to
-- shadow what this function names: the search path lists pg_temp explicitly and LAST (an unlisted
-- pg_temp is searched first), and every relation in the body is schema-qualified. SecurityDeclarationIT
-- replays the shadowing attack as the application role. TEMPORARY is not revoked here: the migration
-- role does not own the database, and the roles are provisioned out of band; the idiom does not
-- depend on it.
CREATE FUNCTION public.record_security_change() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    old_row    JSONB := CASE WHEN TG_OP = 'INSERT' THEN '{}'::jsonb ELSE pg_catalog.to_jsonb(OLD) END;
    new_row    JSONB := CASE WHEN TG_OP = 'DELETE' THEN '{}'::jsonb ELSE pg_catalog.to_jsonb(NEW) END;
    key_row    JSONB := CASE WHEN TG_OP = 'DELETE' THEN old_row ELSE new_row END;
    watched    TEXT[];
    col        TEXT;
BEGIN
    IF TG_TABLE_NAME = 'tenant' THEN
        watched := ARRAY['profile'];
    ELSE
        watched := ARRAY['sender_constraint', 'user_audiences', 'resource_identifier', 'grants_valid_after'];
    END IF;
    FOREACH col IN ARRAY watched LOOP
        IF (old_row ->> col) IS DISTINCT FROM (new_row ->> col) THEN
            IF TG_TABLE_NAME = 'tenant' THEN
                INSERT INTO public.security_history (tenant_id, column_name, old_value, new_value)
                VALUES ((key_row ->> 'tenant_id')::uuid, col, old_row ->> col, new_row ->> col);
            ELSE
                INSERT INTO public.security_history (tenant_id, baseline_id, client_key, column_name, old_value, new_value)
                VALUES ((key_row ->> 'tenant_id')::uuid, (key_row ->> 'baseline_id')::uuid, key_row ->> 'client_key',
                        col, old_row ->> col, new_row ->> col);
            END IF;
        END IF;
    END LOOP;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.record_security_change() FROM PUBLIC;

CREATE TRIGGER trg_tenant_security_history
    AFTER INSERT OR DELETE OR UPDATE OF profile ON tenant
    FOR EACH ROW EXECUTE FUNCTION public.record_security_change();

CREATE TRIGGER trg_oauth_client_security_history
    AFTER INSERT OR DELETE OR UPDATE OF sender_constraint, user_audiences, resource_identifier, grants_valid_after
    ON oauth_client
    FOR EACH ROW EXECUTE FUNCTION public.record_security_change();
