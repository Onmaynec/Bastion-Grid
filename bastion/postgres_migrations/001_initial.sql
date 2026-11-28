-- PostgreSQL 16+; run once using a trusted database administrator.
-- No login role or credentials are created by the application.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='bastion_runtime') THEN
        CREATE ROLE bastion_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;
REVOKE ALL ON SCHEMA bastion FROM PUBLIC;
GRANT USAGE ON SCHEMA bastion TO bastion_runtime;

CREATE TABLE bastion.tenant_roles (
    role_name name PRIMARY KEY,
    tenant text NOT NULL CHECK (length(tenant) BETWEEN 1 AND 200)
);
CREATE FUNCTION bastion.bound_tenant() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, bastion
    AS $$ SELECT tenant FROM bastion.tenant_roles WHERE role_name = session_user $$;
REVOKE ALL ON FUNCTION bastion.bound_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastion.bound_tenant() TO bastion_runtime;

-- Tenant-local transactional sequences preserve imported sequence numbers without
-- exposing a global counter or allowing one runtime role to reset another's IDs.
CREATE TABLE bastion.tenant_counters (
    tenant text NOT NULL, stream text NOT NULL CHECK (stream IN ('events','audit')),
    value bigint NOT NULL CHECK (value >= 0), PRIMARY KEY(tenant,stream)
);
CREATE FUNCTION bastion.allocate_seq(stream_name text) RETURNS bigint
    LANGUAGE sql VOLATILE SET search_path = pg_catalog,bastion
    AS $$
    INSERT INTO bastion.tenant_counters AS c VALUES (bastion.bound_tenant(),stream_name,1)
    ON CONFLICT (tenant,stream) DO UPDATE SET value=c.value+1 RETURNING value
    $$;
REVOKE ALL ON FUNCTION bastion.allocate_seq(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastion.allocate_seq(text) TO bastion_runtime;

CREATE TABLE bastion.identities (
    token_hash text NOT NULL, tenant text NOT NULL, subject text NOT NULL,
    role text NOT NULL, expires double precision NOT NULL, revoked integer NOT NULL DEFAULT 0,
    id text NOT NULL, version integer NOT NULL DEFAULT 1, policy text NOT NULL,
    PRIMARY KEY(tenant,token_hash), UNIQUE(tenant,subject), UNIQUE(tenant,id)
);
CREATE TABLE bastion.sessions (
    token_hash text NOT NULL, identity_hash text NOT NULL, csrf text NOT NULL,
    expires double precision NOT NULL, id text NOT NULL, created_at double precision NOT NULL DEFAULT 0,
    last_seen double precision NOT NULL DEFAULT 0, tenant text NOT NULL DEFAULT bastion.bound_tenant(),
    PRIMARY KEY(tenant,token_hash), UNIQUE(tenant,id),
    FOREIGN KEY(tenant,identity_hash) REFERENCES bastion.identities(tenant,token_hash)
);
CREATE TABLE bastion.objects (
    tenant text NOT NULL, kind text NOT NULL, id text NOT NULL, version integer NOT NULL,
    body text NOT NULL CHECK(jsonb_typeof(body::jsonb)='object'),
    PRIMARY KEY(tenant,kind,id)
);
CREATE TABLE bastion.events (
    seq bigint NOT NULL DEFAULT bastion.allocate_seq('events'), tenant text NOT NULL,
    source_id text NOT NULL, event_id text NOT NULL, event_time text NOT NULL,
    body text NOT NULL CHECK(jsonb_typeof(body::jsonb)='object'), digest text NOT NULL,
    processed integer NOT NULL DEFAULT 0, work_state text NOT NULL DEFAULT 'pending',
    attempts integer NOT NULL DEFAULT 0, next_attempt double precision NOT NULL DEFAULT 0,
    error_code text, work_revision integer NOT NULL DEFAULT 1, accepted_at double precision NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,seq), UNIQUE(tenant,source_id,event_id)
);
CREATE INDEX events_tenant_time ON bastion.events(tenant,event_time,seq);
CREATE INDEX events_work ON bastion.events(tenant,processed,work_state,next_attempt,seq);
CREATE INDEX events_type ON bastion.events(tenant,(body::jsonb #>> '{attributes,event_type}'),seq);
CREATE TABLE bastion.audit (
    seq bigint NOT NULL DEFAULT bastion.allocate_seq('audit'), tenant text NOT NULL,
    body text NOT NULL CHECK(jsonb_typeof(body::jsonb)='object'), prev_hash text NOT NULL, hash text NOT NULL,
    PRIMARY KEY(tenant,seq)
);
CREATE TABLE bastion.idempotency (
    tenant text NOT NULL, subject text NOT NULL, operation text NOT NULL, key text NOT NULL,
    digest text NOT NULL, object_id text NOT NULL, PRIMARY KEY(tenant,subject,operation,key)
);
CREATE TABLE bastion.detections (
    tenant text NOT NULL, rule_id text NOT NULL, rule_version integer NOT NULL,
    event_seq bigint NOT NULL, alert_id text NOT NULL,
    PRIMARY KEY(tenant,rule_id,rule_version,event_seq),
    FOREIGN KEY(tenant,event_seq) REFERENCES bastion.events(tenant,seq)
);
CREATE TABLE bastion.sources (
    id text NOT NULL, tenant text NOT NULL, source_id text NOT NULL,
    name text NOT NULL, collector_id text NOT NULL, asset_ids text NOT NULL,
    enabled integer NOT NULL, version integer NOT NULL, created_at text NOT NULL,
    last_seen text, accepted_count bigint NOT NULL DEFAULT 0, duplicate_count bigint NOT NULL DEFAULT 0,
    PRIMARY KEY(tenant,id), UNIQUE(tenant,source_id),
    FOREIGN KEY(tenant,collector_id) REFERENCES bastion.identities(tenant,id)
);
CREATE TABLE bastion.telemetry_quotas (
    tenant text PRIMARY KEY, max_events_per_minute bigint NOT NULL,
    max_bytes_per_day bigint NOT NULL, max_pending bigint NOT NULL, version integer NOT NULL
);
CREATE TABLE bastion.telemetry_usage (
    tenant text NOT NULL, period text NOT NULL, bucket bigint NOT NULL,
    events bigint NOT NULL, bytes bigint NOT NULL, PRIMARY KEY(tenant,period,bucket)
);
CREATE TABLE bastion.worker_progress (
    tenant text PRIMARY KEY, last_attempt double precision NOT NULL,
    last_success double precision, last_error_code text
);
CREATE TABLE bastion.outbox (
    tenant text NOT NULL, audit_seq bigint NOT NULL, topic text NOT NULL,
    payload text NOT NULL, audit_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(tenant,audit_seq), FOREIGN KEY(tenant,audit_seq) REFERENCES bastion.audit(tenant,seq)
);

DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['identities','sessions','objects','events','audit','idempotency','detections',
        'sources','telemetry_quotas','telemetry_usage','worker_progress','tenant_counters','outbox'] LOOP
        EXECUTE format('ALTER TABLE bastion.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format('ALTER TABLE bastion.%I FORCE ROW LEVEL SECURITY',t);
        EXECUTE format('CREATE POLICY tenant_boundary ON bastion.%I TO bastion_runtime USING (tenant=bastion.bound_tenant()) WITH CHECK (tenant=bastion.bound_tenant())',t);
        EXECUTE format('GRANT SELECT ON bastion.%I TO bastion_runtime',t);
    END LOOP;
END $$;
GRANT INSERT, UPDATE, DELETE ON bastion.sessions TO bastion_runtime;
GRANT INSERT, UPDATE ON bastion.identities,bastion.objects,bastion.events,bastion.sources,
    bastion.telemetry_quotas,bastion.worker_progress,bastion.tenant_counters TO bastion_runtime;
GRANT INSERT ON bastion.audit,bastion.detections,bastion.idempotency TO bastion_runtime;
GRANT INSERT,UPDATE,DELETE ON bastion.telemetry_usage TO bastion_runtime;

-- An audit append and its outbox record commit/rollback together. No dispatcher,
-- external delivery or endpoint execution is enabled in this laboratory release.
CREATE FUNCTION bastion.audit_to_outbox() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,bastion
    AS $$ BEGIN
        IF NEW.tenant IS DISTINCT FROM bastion.bound_tenant() THEN
            RAISE EXCEPTION 'tenant mismatch';
        END IF;
        INSERT INTO bastion.outbox(tenant,audit_seq,topic,payload,audit_hash)
        VALUES(NEW.tenant,NEW.seq,NEW.body::jsonb->>'action',NEW.body,NEW.hash);
        RETURN NEW;
    END $$;
REVOKE ALL ON FUNCTION bastion.audit_to_outbox() FROM PUBLIC;
CREATE TRIGGER audit_outbox AFTER INSERT ON bastion.audit
    FOR EACH ROW EXECUTE FUNCTION bastion.audit_to_outbox();
