-- Preserve the original audit outbox; a separate leased delivery ledger covers both streams.
CREATE TABLE bastion.delivery_queue (
    tenant text NOT NULL, stream text NOT NULL CHECK (stream IN ('event','audit')),
    seq bigint NOT NULL, state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','leased','retry','dead','done')),
    attempts integer NOT NULL DEFAULT 0, due double precision NOT NULL DEFAULT 0,
    lease text, lease_until double precision, error_code text, receipt text,
    revision integer NOT NULL DEFAULT 1, PRIMARY KEY(tenant,stream,seq)
);
CREATE INDEX delivery_due ON bastion.delivery_queue(tenant,state,due,seq);
CREATE TABLE bastion.delivery_target (tenant text PRIMARY KEY, broker_id text NOT NULL);
CREATE TABLE bastion.gateway_collectors (
    tenant text NOT NULL, collector_id text NOT NULL, fingerprint text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','active','revoked')),
    enrollment_hash text, expires double precision NOT NULL, revision integer NOT NULL,
    PRIMARY KEY(tenant,collector_id), UNIQUE(tenant,fingerprint)
);
-- Existing committed messages are replayable exactly once per logical broker.
INSERT INTO bastion.delivery_queue(tenant,stream,seq) SELECT tenant,'event',seq FROM bastion.events;
INSERT INTO bastion.delivery_queue(tenant,stream,seq) SELECT tenant,'audit',audit_seq FROM bastion.outbox;
DO $$ DECLARE t text; BEGIN
    FOREACH t IN ARRAY ARRAY['delivery_queue','delivery_target','gateway_collectors'] LOOP
        EXECUTE format('ALTER TABLE bastion.%I ENABLE ROW LEVEL SECURITY',t);
        EXECUTE format('ALTER TABLE bastion.%I FORCE ROW LEVEL SECURITY',t);
        EXECUTE format('CREATE POLICY tenant_boundary ON bastion.%I TO bastion_runtime USING (tenant=bastion.bound_tenant()) WITH CHECK (tenant=bastion.bound_tenant())',t);
        EXECUTE format('GRANT SELECT,INSERT,UPDATE ON bastion.%I TO bastion_runtime',t);
    END LOOP;
END $$;
CREATE FUNCTION bastion.enqueue_delivery() RETURNS trigger
    LANGUAGE plpgsql SET search_path=pg_catalog,bastion
    AS $$ BEGIN
        IF TG_TABLE_NAME='events' THEN
            INSERT INTO bastion.delivery_queue(tenant,stream,seq) VALUES(NEW.tenant,'event',NEW.seq);
        ELSE
            INSERT INTO bastion.delivery_queue(tenant,stream,seq) VALUES(NEW.tenant,'audit',NEW.seq);
        END IF;
        RETURN NEW;
    END $$;
REVOKE ALL ON FUNCTION bastion.enqueue_delivery() FROM PUBLIC;
CREATE TRIGGER event_delivery AFTER INSERT ON bastion.events
    FOR EACH ROW EXECUTE FUNCTION bastion.enqueue_delivery();
CREATE TRIGGER audit_delivery AFTER INSERT ON bastion.audit
    FOR EACH ROW EXECUTE FUNCTION bastion.enqueue_delivery();
