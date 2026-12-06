-- Local retention is opt-in. The runtime cannot DELETE audit/evidence or
-- arbitrary events/ledger rows; only the narrow, tenant-bound function below.
CREATE TABLE bastion.retention_policy (
 tenant text PRIMARY KEY, version integer NOT NULL CHECK(version>=1),
 events_days integer NOT NULL CHECK(events_days BETWEEN 0 AND 3650),
 audit_delivery_days integer NOT NULL CHECK(audit_delivery_days BETWEEN 0 AND 3650)
);
CREATE TABLE bastion.retention_holds (
 tenant text NOT NULL, scope text NOT NULL CHECK(scope IN ('tenant','asset','event')),
 resource text NOT NULL, active integer NOT NULL CHECK(active IN (0,1)),
 version integer NOT NULL CHECK(version>=1), reason text NOT NULL,
 PRIMARY KEY(tenant,scope,resource)
);
CREATE INDEX retention_active_holds ON bastion.retention_holds(tenant,active,scope,resource);
CREATE TABLE bastion.retention_archives (
 tenant text NOT NULL, id text NOT NULL, stream text NOT NULL CHECK(stream IN ('event','audit')),
 sha256 text NOT NULL, checkpoint_seq bigint NOT NULL, checkpoint_hash text NOT NULL,
 checkpoint_digest text NOT NULL, policy_version integer NOT NULL,
 row_count integer NOT NULL CHECK(row_count BETWEEN 1 AND 100), created_at text NOT NULL,
 PRIMARY KEY(tenant,id)
);
CREATE TABLE bastion.retention_tombstones (
 tenant text NOT NULL, stream text NOT NULL CHECK(stream IN ('event','audit')),
 seq bigint NOT NULL CHECK(seq>0), source_id text NOT NULL, event_id text NOT NULL,
 digest text NOT NULL, archive_id text NOT NULL,
 PRIMARY KEY(tenant,stream,seq),
 FOREIGN KEY(tenant,archive_id) REFERENCES bastion.retention_archives(tenant,id),
 CHECK((stream='event' AND source_id<>'' AND event_id<>'' AND length(digest)=64)
       OR (stream='audit' AND source_id='' AND event_id='' AND digest=''))
);
CREATE UNIQUE INDEX retention_event_identity ON bastion.retention_tombstones(tenant,source_id,event_id) WHERE stream='event';
CREATE INDEX retention_event_age ON bastion.events(tenant,accepted_at,seq) WHERE processed=1 AND work_state='done';
CREATE INDEX retention_detection_reference ON bastion.detections(tenant,event_seq);
CREATE INDEX retention_alert_reference ON bastion.objects(tenant,(body::jsonb #>> '{event_seq}')) WHERE kind='alerts';
CREATE TABLE bastion.retention_usage (
 tenant text PRIMARY KEY, events bigint NOT NULL CHECK(events>=0), event_bytes bigint NOT NULL CHECK(event_bytes>=0)
);
INSERT INTO bastion.retention_usage SELECT tenant,count(*),sum(octet_length(body)) FROM bastion.events GROUP BY tenant;
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['retention_policy','retention_holds','retention_archives','retention_tombstones','retention_usage'] LOOP
  EXECUTE format('ALTER TABLE bastion.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE bastion.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_boundary ON bastion.%I TO bastion_runtime USING (tenant=bastion.bound_tenant()) WITH CHECK (tenant=bastion.bound_tenant())',t);
  EXECUTE format('GRANT SELECT ON bastion.%I TO bastion_runtime',t);
 END LOOP;
END $$;
GRANT INSERT,UPDATE ON bastion.retention_policy,bastion.retention_holds TO bastion_runtime;
GRANT INSERT ON bastion.retention_archives,bastion.retention_tombstones TO bastion_runtime;

-- Counters are maintained by the same transaction as the event, even on import.
CREATE FUNCTION bastion.retention_usage_delta() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bastion AS $$
 DECLARE event_tenant text;
 BEGIN
  event_tenant := CASE WHEN TG_OP='DELETE' THEN OLD.tenant ELSE NEW.tenant END;
  IF event_tenant IS DISTINCT FROM bastion.bound_tenant() THEN RAISE EXCEPTION 'tenant mismatch'; END IF;
  IF TG_OP='INSERT' THEN
   INSERT INTO bastion.retention_usage AS u VALUES(event_tenant,1,octet_length(NEW.body))
   ON CONFLICT(tenant) DO UPDATE SET events=u.events+1,event_bytes=u.event_bytes+excluded.event_bytes;
   RETURN NEW;
  ELSIF TG_OP='DELETE' THEN
   UPDATE bastion.retention_usage SET events=events-1,event_bytes=event_bytes-octet_length(OLD.body) WHERE tenant=event_tenant;
   RETURN OLD;
  ELSE
   IF NEW.tenant<>OLD.tenant THEN RAISE EXCEPTION 'tenant mismatch'; END IF;
   UPDATE bastion.retention_usage SET event_bytes=event_bytes+octet_length(NEW.body)-octet_length(OLD.body) WHERE tenant=event_tenant;
   RETURN NEW;
  END IF;
 END $$;
REVOKE ALL ON FUNCTION bastion.retention_usage_delta() FROM PUBLIC;
CREATE TRIGGER retention_usage_delta AFTER INSERT OR DELETE OR UPDATE OF body ON bastion.events
 FOR EACH ROW EXECUTE FUNCTION bastion.retention_usage_delta();

-- Archive tombstones are imported before audit so restored delivery state is
-- not recreated by the enqueue trigger. Historical audit and outbox stay intact.
CREATE OR REPLACE FUNCTION bastion.enqueue_delivery() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,bastion AS $$ BEGIN
 IF TG_TABLE_NAME='events' THEN
  IF EXISTS(SELECT 1 FROM bastion.retention_tombstones WHERE tenant=NEW.tenant AND stream='event'
           AND (seq=NEW.seq OR (source_id=NEW.source_id AND event_id=NEW.event_id))) THEN
   RAISE EXCEPTION 'retired event identity';
  END IF;
  INSERT INTO bastion.delivery_queue(tenant,stream,seq) VALUES(NEW.tenant,'event',NEW.seq);
 ELSE
  IF NOT EXISTS(SELECT 1 FROM bastion.retention_tombstones WHERE tenant=NEW.tenant AND stream='audit' AND seq=NEW.seq) THEN
   INSERT INTO bastion.delivery_queue(tenant,stream,seq) VALUES(NEW.tenant,'audit',NEW.seq);
  END IF;
 END IF;
 RETURN NEW;
 END $$;

-- Defense in depth: no broad DELETE grant, deny active holds, referenced events,
-- unprocessed/unconfirmed delivery and stale policy even for a direct SQL call.
-- Archive bytes and the audit prefix are verified by the application before use.
CREATE FUNCTION bastion.retention_prune(stream_name text,target_seq bigint,expected_receipt text) RETURNS integer
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,bastion AS $$
 DECLARE t text := bastion.bound_tenant(); days integer; n integer;
 BEGIN
 IF t IS NULL OR stream_name NOT IN ('event','audit') OR length(expected_receipt)<>64 THEN
  RAISE EXCEPTION 'invalid retirement';
 END IF;
 PERFORM pg_advisory_xact_lock(771826,hashtext(t));
 SELECT CASE WHEN stream_name='event' THEN p.events_days ELSE p.audit_delivery_days END INTO days
 FROM bastion.retention_tombstones k JOIN bastion.retention_archives a
 ON a.tenant=k.tenant AND a.id=k.archive_id AND a.stream=k.stream
 JOIN bastion.retention_policy p ON p.tenant=k.tenant AND p.version=a.policy_version
 WHERE k.tenant=t AND k.stream=stream_name AND k.seq=target_seq;
 IF days IS NULL OR days=0 THEN RAISE EXCEPTION 'retention disabled or archive missing'; END IF;
 IF stream_name='event' THEN
  IF NOT EXISTS(SELECT 1 FROM bastion.events e JOIN bastion.retention_tombstones k
    ON k.tenant=e.tenant AND k.stream='event' AND k.seq=e.seq AND k.source_id=e.source_id
       AND k.event_id=e.event_id AND k.digest=e.digest
    WHERE e.tenant=t AND e.seq=target_seq AND e.processed=1 AND e.work_state='done'
      AND e.accepted_at>0 AND e.accepted_at<=extract(epoch FROM clock_timestamp())-days*86400::bigint
      AND NOT EXISTS(SELECT 1 FROM bastion.detections d WHERE d.tenant=t AND d.event_seq=e.seq)
      AND NOT EXISTS(SELECT 1 FROM bastion.objects o WHERE o.tenant=t AND o.kind='alerts'
                         AND (o.body::jsonb #>> '{event_seq}')=e.seq::text)
      AND NOT EXISTS(SELECT 1 FROM bastion.retention_holds h WHERE h.tenant=t AND h.active=1
           AND (h.scope='tenant' OR (h.scope='event' AND h.resource=e.seq::text)
                OR (h.scope='asset' AND h.resource=e.body::jsonb->>'asset_id'))))
  THEN RAISE EXCEPTION 'event protected'; END IF;
 ELSE
  IF EXISTS(SELECT 1 FROM bastion.retention_holds WHERE tenant=t AND active=1)
    OR NOT EXISTS(SELECT 1 FROM bastion.audit a WHERE a.tenant=t AND a.seq=target_seq
       AND (a.body::jsonb->>'time')::timestamptz<=clock_timestamp()-make_interval(days=>days))
  THEN RAISE EXCEPTION 'audit delivery protected'; END IF;
 END IF;
 DELETE FROM bastion.delivery_queue WHERE tenant=t AND stream=stream_name AND seq=target_seq
  AND state='done' AND receipt=expected_receipt AND lease IS NULL AND lease_until IS NULL;
 GET DIAGNOSTICS n=ROW_COUNT;
 IF n<>1 THEN RAISE EXCEPTION 'delivery not confirmed'; END IF;
 IF stream_name='event' THEN
  DELETE FROM bastion.events WHERE tenant=t AND seq=target_seq;
  GET DIAGNOSTICS n=ROW_COUNT;
  IF n<>1 THEN RAISE EXCEPTION 'event missing'; END IF;
 END IF;
 RETURN 1;
 END $$;
REVOKE ALL ON FUNCTION bastion.retention_prune(text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastion.retention_prune(text,bigint,text) TO bastion_runtime;
