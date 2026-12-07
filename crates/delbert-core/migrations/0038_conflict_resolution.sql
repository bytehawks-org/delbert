-- Conflict resolution (docs/POLICY.md "Conflicts").
--
-- A tenant may set its own default strategy chain (comma-separated, e.g. `specificity,priority,error`);
-- NULL uses the Core's (`DELBERT_CONFLICT_STRATEGY`).
ALTER TABLE tenants ADD COLUMN conflict_strategy text;

-- Resolution records: an administrator's decision for one conflict (`what`, as the compiler reports
-- it) on one agent, the agents of a group or the whole tenant: the policy `winner` keeps the key.
-- Active once approved (at once when the tenant does not require approval) and until it expires.
CREATE TABLE conflict_resolutions (
    id          bigserial PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id),
    what        text NOT NULL,
    scope       text NOT NULL CHECK (scope IN ('tenant', 'group', 'agent')),
    target      text NOT NULL DEFAULT '',
    winner      text NOT NULL,
    reason      text NOT NULL,
    expires_at  timestamptz,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    approved_by text,
    approved_at timestamptz,
    CHECK ((scope = 'tenant') = (target = ''))
);
CREATE INDEX conflict_resolutions_by_tenant ON conflict_resolutions (tenant_id);
