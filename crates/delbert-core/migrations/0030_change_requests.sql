-- Four-eyes approval for shared artifacts and variables (docs/RBAC.md "Change requests"),
-- and service accounts.

-- A change to an artifact or a variable waiting for a second person. tenant_id NULL = a global
-- (platform) artifact or variable. Only `state`, `decided_by`, `decided_at` and `comment` change,
-- once, from `submitted`; every step is also in the hash-chained audit trail.
CREATE TABLE change_requests (
    id           bigserial PRIMARY KEY,
    tenant_id    uuid REFERENCES tenants (id),
    kind         text NOT NULL CHECK (kind IN ('artifact', 'variable')),
    op           text NOT NULL CHECK (op IN ('put', 'delete')),
    name         text NOT NULL,
    -- Variables: the layer (`global`, `tenant`, `group`, `agent`) and its group or agent name.
    scope        text NOT NULL DEFAULT '',
    target       text NOT NULL DEFAULT '',
    -- Artifact: {"sha256", "size"} (the content is already in the object store).
    -- Variable put: {"value", "locked"}. Delete: {}.
    payload      jsonb NOT NULL,
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    state        text NOT NULL DEFAULT 'submitted' CHECK (state IN ('submitted', 'applied', 'rejected', 'withdrawn')),
    decided_by   text,
    decided_at   timestamptz,
    comment      text
);
CREATE INDEX change_requests_open_idx ON change_requests (tenant_id, id) WHERE state = 'submitted';
CREATE INDEX change_requests_tenant_idx ON change_requests (tenant_id, id);

CREATE FUNCTION change_requests_guard() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'change_requests cannot be deleted';
    END IF;
    IF OLD.state <> 'submitted' THEN
        RAISE EXCEPTION 'change request % is already decided', OLD.id;
    END IF;
    IF (NEW.tenant_id, NEW.kind, NEW.op, NEW.name, NEW.scope, NEW.target, NEW.payload, NEW.requested_by, NEW.requested_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.kind, OLD.op, OLD.name, OLD.scope, OLD.target, OLD.payload, OLD.requested_by, OLD.requested_at) THEN
        RAISE EXCEPTION 'a change request cannot be edited';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER change_requests_guard
    BEFORE UPDATE OR DELETE ON change_requests
    FOR EACH ROW EXECUTE FUNCTION change_requests_guard();

REVOKE DELETE, TRUNCATE ON change_requests FROM delbert_app;

-- Platform-wide settings: a single row.
CREATE TABLE platform_settings (
    id                        boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- Changes to global artifacts and variables need a second person.
    globals_approval_required boolean NOT NULL DEFAULT false
);
INSERT INTO platform_settings DEFAULT VALUES;

-- Service accounts: no password, no interactive login, no MFA; they act only through API tokens
-- that an administrator issues for them.
ALTER TABLE users ADD COLUMN kind text NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'service'));
