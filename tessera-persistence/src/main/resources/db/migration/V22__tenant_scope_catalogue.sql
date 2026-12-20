-- V22 — a realm's scope catalogue (ADR-IAM-010, "A realm's scope catalogue"), and the history of
-- every column the operator's declaration writes (ADR-IAM-009 D5).
--
-- tenant.scopes: the scope values the realm serves, whitespace-separated like allowed_scopes and
-- audiences. Its discovery document publishes them as scopes_supported (RFC 8414 §2, OpenID Connect
-- Discovery 1.0 §3), and its token and authorization endpoints refuse a requested scope outside them
-- with invalid_scope (RFC 6749 §5.2, §4.1.2.1), whatever the client is registered for. NULL declares
-- none: the realm publishes the server-wide default and is bounded by client registration alone, as
-- every realm was before this column, so no existing realm changes. Written only by the operator's
-- declaration, as the administrative role (V16 keeps the application role at SELECT).
--
-- The CHECK is the registry's own floor under the declaration's checks: single-space-separated RFC
-- 6749 §3.3 scope tokens (%x21 / %x23-5B / %x5D-7E), openid among them, because an OpenID Provider
-- supports that scope (OpenID Connect Discovery 1.0 §3).
ALTER TABLE tenant ADD COLUMN scopes TEXT;

ALTER TABLE tenant ADD CONSTRAINT ck_tenant_scopes CHECK (
    scopes IS NULL
    OR (scopes ~ '^[]!#-[^-~]+( []!#-[^-~]+)*$' AND (' ' || scopes || ' ') LIKE '% openid %'));

COMMENT ON COLUMN tenant.scopes IS
    'The realm''s scope catalogue, space-separated, holding openid; NULL for none (ADR-IAM-010). Written by the operator declaration only.';

-- V21's history trigger recorded the columns the declaration updated. The declaration now also
-- writes a tenant's scope catalogue and the registration of a client it creates, so the trigger
-- records those too: every value the operator writes has a history row, a raw SQL write included.
-- A client's secret_hash is never recorded. The function keeps V21's safe-definer idiom (pg_temp
-- listed last, every relation schema-qualified); CREATE OR REPLACE keeps its owner and its
-- privileges, and they are revoked again below all the same.
CREATE OR REPLACE FUNCTION public.record_security_change() RETURNS trigger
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
        watched := ARRAY['profile', 'scopes'];
    ELSE
        watched := ARRAY['sender_constraint', 'user_audiences', 'resource_identifier', 'grants_valid_after',
                         'client_type', 'auth_method', 'allowed_grants', 'allowed_scopes', 'user_scopes',
                         'audiences', 'jwks', 'assertion_issuer', 'assertion_subject'];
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

DROP TRIGGER trg_tenant_security_history ON tenant;
CREATE TRIGGER trg_tenant_security_history
    AFTER INSERT OR DELETE OR UPDATE OF profile, scopes ON tenant
    FOR EACH ROW EXECUTE FUNCTION public.record_security_change();

DROP TRIGGER trg_oauth_client_security_history ON oauth_client;
CREATE TRIGGER trg_oauth_client_security_history
    AFTER INSERT OR DELETE OR UPDATE OF sender_constraint, user_audiences, resource_identifier, grants_valid_after,
        client_type, auth_method, allowed_grants, allowed_scopes, user_scopes, audiences, jwks, assertion_issuer,
        assertion_subject
    ON oauth_client
    FOR EACH ROW EXECUTE FUNCTION public.record_security_change();

COMMENT ON TABLE security_history IS
    'Append-only history of the columns the operator declaration writes, a client it creates and a realm''s scope catalogue included; written by trigger only (ADR-IAM-009 D5, V21, V22).';
