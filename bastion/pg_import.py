"""Offline, all-or-nothing SQLite schema 3–7 tenant import with digest verification."""
import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from contextlib import closing

from .core import Problem, canonical, verify, evidence_checkpoint
from .migrations import CURRENT_SCHEMA
from .postgres import PostgresStore

# Parent tables precede children. Column order is part of the versioned import contract.
TABLES = {
    'identities': 'token_hash tenant subject role expires revoked id version policy auth_method oidc_issuer oidc_sub',
    'sessions': 'token_hash identity_hash csrf expires id created_at last_seen auth_method acr auth_time idle_seconds policy_digest',
    'federated_policy': 'tenant issuer client_id revision digest expires',
    'objects': 'tenant kind id version body',
    'retention_policy': 'tenant version events_days audit_delivery_days',
    'retention_holds': 'tenant scope resource active version reason',
    'retention_archives': 'tenant id stream sha256 checkpoint_seq checkpoint_hash checkpoint_digest policy_version row_count created_at',
    'retention_tombstones': 'tenant stream seq source_id event_id digest archive_id',
    'events': 'seq tenant source_id event_id event_time body digest processed work_state attempts next_attempt error_code work_revision accepted_at envelope_digest',
    'audit': 'seq tenant body prev_hash hash',
    'idempotency': 'tenant subject operation key digest object_id',
    'detections': 'tenant rule_id rule_version event_seq alert_id',
    'sources': 'id tenant source_id name collector_id asset_ids enabled version created_at last_seen accepted_count duplicate_count',
    'telemetry_quotas': 'tenant max_events_per_minute max_bytes_per_day max_pending version',
    'telemetry_usage': 'tenant period bucket events bytes',
    'worker_progress': 'tenant last_attempt last_success last_error_code',
    'gateway_collectors': 'tenant collector_id fingerprint state enrollment_hash expires revision',
    'delivery_target': 'tenant broker_id',
    'delivery_queue': 'tenant stream seq state attempts due lease lease_until error_code receipt revision',
}


def read_rows(db, table, tenant, sqlite_source):
    cols = TABLES[table].split()
    if sqlite_source:
        existing = {row[1] for row in db.execute(f'PRAGMA table_info({table})')}
        if not existing and (table.startswith('retention_') or table in ('federated_policy','gateway_collectors','delivery_target','delivery_queue')):
            return []  # Schema 3 has no federation.
        # Only known optional columns introduced in schema 4 may be defaulted.
        defaults = {'auth_method': "'lab'", 'oidc_issuer':'NULL', 'oidc_sub':'NULL',
                    'acr':'NULL','auth_time':'NULL','idle_seconds':'NULL','policy_digest':'NULL','envelope_digest':'NULL'}
        selected = ','.join('s.'+c if c in existing else defaults[c] for c in cols)
    else:
        selected = ','.join('s.'+c for c in cols)
    if sqlite_source and table == 'sessions':
        statement = f'SELECT {selected} FROM sessions s JOIN identities i ON i.token_hash=s.identity_hash WHERE i.tenant=?'
    else:
        statement = f'SELECT {selected} FROM {table} s WHERE s.tenant=?'
    # Compare canonical values not DB specific text rendering or collation.
    rows = [tuple(row[i] for i in range(len(cols))) for row in db.execute(statement, (tenant,))]
    if sqlite_source and table == 'events':
        checked = []
        for row in rows:
            expected = hashlib.sha256(row[cols.index('body')].encode()).hexdigest()
            if 'envelope_digest' in existing and row[-1] != expected:
                raise ValueError('Event envelope integrity mismatch')
            checked.append((*row[:-1], expected))
        rows = checked
    return rows


def fingerprint(rows):
    h = hashlib.sha256()
    for row in sorted(canonical(row) for row in rows):
        h.update(row.encode() + b'\n')
    return {'count': len(rows), 'sha256': h.hexdigest()}


def validate_evidence(db, tenant):
    audit = [dict(seq=r[0], body=json.loads(r[1]), prev_hash=r[2], hash=r[3]) for r in db.execute(
        'SELECT seq,body,prev_hash,hash FROM audit WHERE tenant=? ORDER BY seq', (tenant,))]
    evidence = [json.loads(r[0]) for r in db.execute(
        "SELECT body FROM objects WHERE tenant=? AND kind='evidence' ORDER BY id", (tenant,))]
    checkpoint = evidence_checkpoint(tenant, audit)
    verify({'format':'bastion-evidence-v2','tenant_id':tenant,'checkpoint':checkpoint,'audit':audit,
            'evidence':evidence,'signature':None,'trust':'unanchored-local-hash-chain'})
    return checkpoint


def import_tenant(source_path, store):
    tenant = store.tenant
    with closing(sqlite3.connect(Path(source_path).resolve(strict=True).as_uri()+'?mode=ro', uri=True)) as source:
        source.execute('BEGIN')
        if source.execute('PRAGMA quick_check').fetchone()[0] != 'ok' or source.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('SQLite integrity check failed')
        source_schema = source.execute('SELECT MAX(version) FROM schema_version').fetchone()[0]
        if source_schema not in (3, 4, 5, 6, CURRENT_SCHEMA):
            raise ValueError('Upgrade SQLite to schema 3–7 before importing')
        if not source.execute('SELECT 1 FROM identities WHERE tenant=?', (tenant,)).fetchone():
            raise ValueError('Source tenant not found')
        checkpoint = validate_evidence(source, tenant)
        if source_schema>=7:
            # Neither a live payload nor its regenerated delivery row may
            # conflict with an archive marker. Preserve original IDs/sequence.
            for table in ('retention_policy','retention_holds','retention_archives','retention_tombstones','retention_usage'):
                if not source.execute(f'PRAGMA table_info({table})').fetchall():
                    raise ValueError('Missing retention table')
            if source.execute("SELECT 1 FROM retention_tombstones k JOIN events e ON e.tenant=k.tenant "
                 "AND k.stream='event' AND (e.seq=k.seq OR (e.source_id=k.source_id AND e.event_id=k.event_id)) WHERE k.tenant=? LIMIT 1",(tenant,)).fetchone():
                raise ValueError('Retired event is still live')
            if source.execute("SELECT 1 FROM retention_tombstones k JOIN delivery_queue q ON q.tenant=k.tenant AND q.stream=k.stream AND q.seq=k.seq WHERE k.tenant=? LIMIT 1",(tenant,)).fetchone():
                raise ValueError('Retired delivery is still live')
            if source.execute("SELECT 1 FROM retention_tombstones k LEFT JOIN audit a ON a.tenant=k.tenant AND a.seq=k.seq WHERE k.tenant=? AND k.stream='audit' AND a.seq IS NULL LIMIT 1",(tenant,)).fetchone():
                raise ValueError('Retired audit delivery has no source record')
            if source.execute("SELECT 1 FROM retention_archives a WHERE a.tenant=? AND a.row_count<>(SELECT COUNT(*) FROM retention_tombstones k WHERE k.tenant=a.tenant AND k.archive_id=a.id AND k.stream=a.stream) LIMIT 1",(tenant,)).fetchone():
                raise ValueError('Retention archive count mismatch')
            usage=source.execute('SELECT events,event_bytes FROM retention_usage WHERE tenant=?',(tenant,)).fetchone() or (0,0)
            actual=source.execute('SELECT COUNT(*),COALESCE(SUM(length(CAST(body AS BLOB))),0) FROM events WHERE tenant=?',(tenant,)).fetchone()
            if tuple(usage)!=tuple(actual):
                raise ValueError('Source retention usage mismatch')
        with store.tx() as target:
            for table in (*TABLES, 'tenant_counters', 'outbox','retention_usage'):
                if target.execute(f'SELECT 1 FROM {table} WHERE tenant=? LIMIT 1', (tenant,)).fetchone():
                    raise ValueError('Target tenant must be empty; no data was changed')
            report = {}
            for table, columns in TABLES.items():
                cols = columns.split()
                rows = read_rows(source, table, tenant, True)
                # Sessions acquire the tenant via the bound login's column default.
                placeholders = ','.join('?' for _ in cols)
                if table == 'delivery_queue':
                    # Insert triggers already generated queue rows. Preserve delivery state
                    # including receipts and leases; older schemas have only the backfill.
                    if source_schema < 5:
                        rows = read_rows(target, table, tenant, False)
                    else:
                        for row in rows:
                            changed = target.execute(
                                'UPDATE delivery_queue SET '+','.join(c+'=?' for c in cols[3:])+
                                ' WHERE tenant=? AND stream=? AND seq=?', (*row[3:],*row[:3])).rowcount
                            if changed != 1:
                                raise ValueError('Missing delivery row')
                else:
                    for row in rows:
                        target.execute(f"INSERT INTO {table}({','.join(cols)}) VALUES({placeholders})", row)
                expected = fingerprint(rows)
                if fingerprint(read_rows(target, table, tenant, False)) != expected:
                    raise ValueError('Migration digest mismatch: '+table)
                report[table] = expected
            for stream in ('events', 'audit'):
                maximum = target.execute(f'SELECT COALESCE(MAX(seq),0) FROM {stream} WHERE tenant=?', (tenant,)).fetchone()[0]
                if stream=='events':
                    retired=target.execute("SELECT COALESCE(MAX(seq),0) FROM retention_tombstones WHERE tenant=? AND stream='event'",(tenant,)).fetchone()[0]
                    maximum=max(maximum,retired)
                target.execute('INSERT INTO tenant_counters VALUES(?,?,?)', (tenant, stream, maximum))
            target_usage=target.execute('SELECT events,event_bytes FROM retention_usage WHERE tenant=?',(tenant,)).fetchone()
            actual=source.execute('SELECT COUNT(*),COALESCE(SUM(length(CAST(body AS BLOB))),0) FROM events WHERE tenant=?',(tenant,)).fetchone()
            if (tuple(target_usage[i] for i in range(2)) if target_usage else (0,0))!=tuple(actual):
                raise ValueError('Migrated storage usage mismatch')
            if validate_evidence(target, tenant) != checkpoint:
                raise ValueError('Migration checkpoint mismatch')
            if target.execute('SELECT COUNT(*) FROM outbox WHERE tenant=?', (tenant,)).fetchone()[0] != report['audit']['count']:
                raise ValueError('Outbox integrity mismatch')
    return {'tenant':tenant,'verified':True,'source_schema':source_schema,'checkpoint':checkpoint,'tables':report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source')
    parser.add_argument('--tenant', required=True)
    args = parser.parse_args()
    dsn = os.environ.get('BASTION_POSTGRES_DSN')
    if not dsn:
        parser.error('Set BASTION_POSTGRES_DSN')
    store = None
    try:
        store = PostgresStore(dsn, args.tenant)
        print(json.dumps(import_tenant(args.source, store), indent=2, ensure_ascii=False))
    except (OSError, sqlite3.Error, RuntimeError, ValueError, Problem):
        parser.exit(1, 'Import failed; source unchanged, target transaction rolled back\n')
    finally:
        if store:
            store.close()


if __name__ == '__main__':
    main()
