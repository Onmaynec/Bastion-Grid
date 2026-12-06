"""Forward-only migrations; rollback is restore of a pre-upgrade SQLite backup."""
import hashlib
import json
import uuid
from pathlib import Path

from .policy import DEFAULT_POLICY
from .backup import snapshot

CURRENT_SCHEMA = 6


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
        db.commit()
    except BaseException:
        db.rollback()
        raise

    return backup_path
