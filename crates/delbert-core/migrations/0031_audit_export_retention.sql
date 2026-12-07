-- SIEM export of the audit trail and retention (docs/install.md "Audit export and retention").

-- How far the export has gone, per sink (today one: 'siem'). The Core advances `seq` only after
-- the sink accepted every event up to it.
CREATE TABLE audit_export_cursor (
    sink         text PRIMARY KEY,
    seq          bigint NOT NULL DEFAULT 0,
    exported_at  timestamptz,
    last_attempt timestamptz,
    last_error   text
);

-- Where the retained chain starts. Events up to `seq` were removed by retention; `hash` is the
-- hash of the event at `seq` (the `prev_hash` of the first event kept) and `events` how many
-- were removed in total, so the rest of the chain and every later anchor still verify.
-- Only `audit_prune` changes it.
CREATE TABLE audit_checkpoint (
    id        boolean PRIMARY KEY DEFAULT true CHECK (id),
    seq       bigint NOT NULL DEFAULT 0,
    hash      bytea,
    events    bigint NOT NULL DEFAULT 0,
    pruned_at timestamptz
);
INSERT INTO audit_checkpoint DEFAULT VALUES;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_checkpoint FROM delbert_app;

-- The append-only trigger now lets `audit_prune` (and only it, through a transaction-local
-- setting) delete events. The runtime role has no DELETE privilege on audit_events anyway.
CREATE OR REPLACE FUNCTION audit_events_immutable() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('delbert.audit_prune', true) = 'on' THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

-- Remove the events up to `upto`, which must be the position of a signed anchor (same hash) and
-- older than `keep_days` (at least 30, whatever the caller asks). Runs as the schema owner, so
-- the runtime role can call it without being able to delete anything else. Returns how many
-- events were removed.
CREATE FUNCTION audit_prune(upto bigint, keep_days integer) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    cp      audit_checkpoint%ROWTYPE;
    h       bytea;
    removed bigint;
BEGIN
    IF keep_days IS NULL OR keep_days < 30 THEN
        RAISE EXCEPTION 'audit retention keeps at least 30 days';
    END IF;
    -- The lock of append (0x44454c42): the chain cannot move meanwhile.
    PERFORM pg_advisory_xact_lock(1145392194);
    SELECT * INTO cp FROM audit_checkpoint FOR UPDATE;
    IF upto <= cp.seq THEN
        RETURN 0;
    END IF;
    SELECT e.hash INTO h FROM audit_events e
        WHERE e.seq = upto AND e.occurred_at < now() - make_interval(days => keep_days)
          AND EXISTS (SELECT 1 FROM audit_anchors a WHERE a.seq = e.seq AND a.hash = e.hash
                      AND a.events = cp.events + (SELECT count(*) FROM audit_events x WHERE x.seq <= upto));
    IF h IS NULL THEN
        RAISE EXCEPTION 'event % is not an anchored position older than % days', upto, keep_days;
    END IF;
    PERFORM set_config('delbert.audit_prune', 'on', true);
    DELETE FROM audit_events WHERE seq <= upto;
    GET DIAGNOSTICS removed = ROW_COUNT;
    PERFORM set_config('delbert.audit_prune', 'off', true);
    UPDATE audit_checkpoint SET seq = upto, hash = h, events = cp.events + removed, pruned_at = now();
    RETURN removed;
END;
$$;

REVOKE ALL ON FUNCTION audit_prune(bigint, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_prune(bigint, integer) TO delbert_app;
