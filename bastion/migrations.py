"""Forward-only migrations; rollback is restore of a pre-upgrade SQLite backup."""
import hashlib
import json
import uuid
from pathlib import Path

from .policy import DEFAULT_POLICY
from .backup import snapshot

CURRENT_SCHEMA = 7


def migrate(db):
    existing = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'").fetchone()
    backup_path = None
    if existing:
        version = db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0]
        if version is None or version > CURRENT_SCHEMA or version < 1:
            raise RuntimeError('Unsupported database schema; do not downgrade this database')
        if version < CURRENT_SCHEMA:
            source_path = db.execute('PRAGMA database_list').fetchone()[2]
            backup_path = source_path+f'.pre-v{CURRENT_SCHEMA}-'+uuid.uuid4().hex[:12]+'.sqlite3'
            snapshot(db, backup_path)
    schema = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
    db.executescript('BEGIN IMMEDIATE;\n'+schema+'\nCOMMIT;')
    db.execute('BEGIN IMMEDIATE')
    try:
        version = db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0]
        if version == 1:
            db.execute('ALTER TABLE identities ADD COLUMN id TEXT')
            db.execute('ALTER TABLE identities ADD COLUMN version INTEGER NOT NULL DEFAULT 1')
            db.execute('ALTER TABLE identities ADD COLUMN policy TEXT')
            for row in db.execute('SELECT token_hash FROM identities').fetchall():
                db.execute('UPDATE identities SET id=?,policy=? WHERE token_hash=?',
                           (str(uuid.uuid4()), json.dumps(DEFAULT_POLICY, sort_keys=True), row[0]))
            db.execute('CREATE UNIQUE INDEX identities_id ON identities(id)')
            # Old sessions are intentionally closed at the authentication boundary.
            db.execute('DELETE FROM sessions')
            db.execute('ALTER TABLE sessions ADD COLUMN id TEXT')
            db.execute('ALTER TABLE sessions ADD COLUMN created_at REAL NOT NULL DEFAULT 0')
            db.execute('ALTER TABLE sessions ADD COLUMN last_seen REAL NOT NULL DEFAULT 0')
            db.execute('CREATE UNIQUE INDEX sessions_id ON sessions(id)')
            db.execute('INSERT INTO schema_version VALUES(2)')
            version = 2
        if version == 2:
            statements = [
                "ALTER TABLE events ADD COLUMN work_state TEXT NOT NULL DEFAULT 'pending'",
                "ALTER TABLE events ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE events ADD COLUMN next_attempt REAL NOT NULL DEFAULT 0",
                "ALTER TABLE events ADD COLUMN error_code TEXT",
                "ALTER TABLE events ADD COLUMN work_revision INTEGER NOT NULL DEFAULT 1",
                "ALTER TABLE events ADD COLUMN accepted_at REAL NOT NULL DEFAULT 0",
                "UPDATE events SET work_state=CASE WHEN processed=1 THEN 'done' ELSE 'pending' END, "
                "accepted_at=COALESCE(CAST(strftime('%s',json_extract(body,'$.ingest_time')) AS REAL),0)",
                "CREATE INDEX events_work ON events(processed,work_state,next_attempt,seq)",
                "CREATE TABLE sources(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,source_id TEXT NOT NULL,"
                "name TEXT NOT NULL,collector_id TEXT NOT NULL,asset_ids TEXT NOT NULL,enabled INTEGER NOT NULL,"
                "version INTEGER NOT NULL,created_at TEXT NOT NULL,last_seen TEXT,accepted_count INTEGER NOT NULL DEFAULT 0,"
                "duplicate_count INTEGER NOT NULL DEFAULT 0,UNIQUE(tenant,source_id))",
                "CREATE TABLE telemetry_quotas(tenant TEXT PRIMARY KEY,max_events_per_minute INTEGER NOT NULL,"
                "max_bytes_per_day INTEGER NOT NULL,max_pending INTEGER NOT NULL,version INTEGER NOT NULL)",
                "CREATE TABLE telemetry_usage(tenant TEXT NOT NULL,period TEXT NOT NULL,bucket INTEGER NOT NULL,"
                "events INTEGER NOT NULL,bytes INTEGER NOT NULL,PRIMARY KEY(tenant,period,bucket))",
                "CREATE TABLE worker_progress(tenant TEXT PRIMARY KEY,last_attempt REAL NOT NULL,last_success REAL,"
                "last_error_code TEXT)",
                "INSERT INTO schema_version VALUES(3)",
            ]
            for statement in statements:
                db.execute(statement)
            version = 3
        if version == 3:
            statements = [
                "ALTER TABLE identities ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'lab' CHECK(auth_method IN ('lab','oidc'))",
                "ALTER TABLE identities ADD COLUMN oidc_issuer TEXT",
                "ALTER TABLE identities ADD COLUMN oidc_sub TEXT",
                "CREATE UNIQUE INDEX identities_oidc_subject ON identities(tenant,oidc_issuer,oidc_sub)",
                "ALTER TABLE sessions ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'lab' CHECK(auth_method IN ('lab','oidc'))",
                "ALTER TABLE sessions ADD COLUMN acr TEXT",
                "ALTER TABLE sessions ADD COLUMN auth_time REAL",
                "ALTER TABLE sessions ADD COLUMN idle_seconds INTEGER",
                "ALTER TABLE sessions ADD COLUMN policy_digest TEXT",
                "CREATE TABLE federated_policy(tenant TEXT PRIMARY KEY,issuer TEXT NOT NULL,client_id TEXT NOT NULL,"
                "revision INTEGER NOT NULL,digest TEXT NOT NULL,expires REAL NOT NULL)",
                "INSERT INTO schema_version VALUES(4)",
            ]
            for statement in statements:
                db.execute(statement)
            version = 4
        if version == 4:
            statements = [
                "CREATE TABLE delivery_queue(tenant TEXT NOT NULL,stream TEXT NOT NULL CHECK(stream IN ('event','audit')),"
                "seq INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','leased','retry','dead','done')),"
                "attempts INTEGER NOT NULL DEFAULT 0,due REAL NOT NULL DEFAULT 0,lease TEXT,lease_until REAL,"
                "error_code TEXT,receipt TEXT,revision INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(tenant,stream,seq))",
                "CREATE INDEX delivery_due ON delivery_queue(tenant,state,due,seq)",
                "CREATE TABLE delivery_target(tenant TEXT PRIMARY KEY,broker_id TEXT NOT NULL)",
                "CREATE TABLE gateway_collectors(tenant TEXT NOT NULL,collector_id TEXT NOT NULL,fingerprint TEXT NOT NULL,"
                "state TEXT NOT NULL CHECK(state IN ('pending','active','revoked')),enrollment_hash TEXT,expires REAL NOT NULL,"
                "revision INTEGER NOT NULL,PRIMARY KEY(tenant,collector_id),UNIQUE(tenant,fingerprint))",
                "INSERT INTO delivery_queue(tenant,stream,seq) SELECT tenant,'event',seq FROM events",
                "INSERT INTO delivery_queue(tenant,stream,seq) SELECT tenant,'audit',seq FROM audit",
                "CREATE TRIGGER event_delivery AFTER INSERT ON events BEGIN "
                "INSERT INTO delivery_queue(tenant,stream,seq) VALUES(NEW.tenant,'event',NEW.seq); END",
                "CREATE TRIGGER audit_delivery AFTER INSERT ON audit BEGIN "
                "INSERT INTO delivery_queue(tenant,stream,seq) VALUES(NEW.tenant,'audit',NEW.seq); END",
                "INSERT INTO schema_version VALUES(5)",
            ]
            for statement in statements:
                db.execute(statement)
            version = 5
        if version == 5:
            db.execute("ALTER TABLE events ADD COLUMN envelope_digest TEXT NOT NULL DEFAULT ''")
            for row in db.execute('SELECT seq,body FROM events'):
                db.execute('UPDATE events SET envelope_digest=? WHERE seq=?',
                           (hashlib.sha256(row['body'].encode()).hexdigest(), row['seq']))
            db.execute('INSERT INTO schema_version VALUES(6)')
            version = 6
        if version == 6:
            statements = [
                "CREATE TABLE retention_policy(tenant TEXT PRIMARY KEY,version INTEGER NOT NULL CHECK(version>=1),"
                "events_days INTEGER NOT NULL CHECK(events_days BETWEEN 0 AND 3650),"
                "audit_delivery_days INTEGER NOT NULL CHECK(audit_delivery_days BETWEEN 0 AND 3650))",
                "CREATE TABLE retention_holds(tenant TEXT NOT NULL,scope TEXT NOT NULL CHECK(scope IN ('tenant','asset','event')),"
                "resource TEXT NOT NULL,active INTEGER NOT NULL CHECK(active IN (0,1)),version INTEGER NOT NULL CHECK(version>=1),"
                "reason TEXT NOT NULL,PRIMARY KEY(tenant,scope,resource))",
                "CREATE INDEX retention_active_holds ON retention_holds(tenant,active,scope,resource)",
                "CREATE TABLE retention_archives(tenant TEXT NOT NULL,id TEXT NOT NULL,stream TEXT NOT NULL CHECK(stream IN ('event','audit')),"
                "sha256 TEXT NOT NULL,checkpoint_seq INTEGER NOT NULL,checkpoint_hash TEXT NOT NULL,checkpoint_digest TEXT NOT NULL,"
                "policy_version INTEGER NOT NULL,row_count INTEGER NOT NULL CHECK(row_count BETWEEN 1 AND 100),created_at TEXT NOT NULL,"
                "PRIMARY KEY(tenant,id))",
                "CREATE TABLE retention_tombstones(tenant TEXT NOT NULL,stream TEXT NOT NULL CHECK(stream IN ('event','audit')),"
                "seq INTEGER NOT NULL CHECK(seq>0),source_id TEXT NOT NULL,event_id TEXT NOT NULL,digest TEXT NOT NULL,archive_id TEXT NOT NULL,"
                "PRIMARY KEY(tenant,stream,seq),FOREIGN KEY(tenant,archive_id) REFERENCES retention_archives(tenant,id),"
                "CHECK((stream='event' AND source_id<>'' AND event_id<>'' AND length(digest)=64) OR "
                "(stream='audit' AND source_id='' AND event_id='' AND digest='')))",
                "CREATE UNIQUE INDEX retention_event_identity ON retention_tombstones(tenant,source_id,event_id) WHERE stream='event'",
                "CREATE INDEX retention_event_age ON events(tenant,accepted_at,seq) WHERE processed=1 AND work_state='done'",
                "CREATE INDEX retention_detection_reference ON detections(tenant,event_seq)",
                "CREATE INDEX retention_alert_reference ON objects(tenant,CAST(json_extract(body,'$.event_seq') AS TEXT)) WHERE kind='alerts'",
                "CREATE TABLE retention_usage(tenant TEXT PRIMARY KEY,events INTEGER NOT NULL CHECK(events>=0),"
                "event_bytes INTEGER NOT NULL CHECK(event_bytes>=0))",
                "INSERT INTO retention_usage SELECT tenant,COUNT(*),SUM(length(CAST(body AS BLOB))) FROM events GROUP BY tenant",
                "CREATE TRIGGER retention_usage_insert AFTER INSERT ON events BEGIN "
                "INSERT INTO retention_usage VALUES(NEW.tenant,1,length(CAST(NEW.body AS BLOB))) ON CONFLICT(tenant) DO UPDATE SET "
                "events=events+1,event_bytes=event_bytes+excluded.event_bytes; END",
                "CREATE TRIGGER retention_usage_delete AFTER DELETE ON events BEGIN "
                "UPDATE retention_usage SET events=events-1,event_bytes=event_bytes-length(CAST(OLD.body AS BLOB)) WHERE tenant=OLD.tenant; END",
                "CREATE TRIGGER retention_usage_update AFTER UPDATE OF body ON events BEGIN "
                "UPDATE retention_usage SET event_bytes=event_bytes+length(CAST(NEW.body AS BLOB))-length(CAST(OLD.body AS BLOB)) WHERE tenant=OLD.tenant; END",
                "INSERT INTO schema_version VALUES(7)",
            ]
            for statement in statements:
                db.execute(statement)
        db.commit()
    except BaseException:
        db.rollback()
        raise

    return backup_path
