"""Trusted setup only. Runtime servers never use the administrator DSN."""
import argparse
import hashlib
import os
from pathlib import Path

import psycopg
from psycopg import sql

MIGRATIONS = Path(__file__).with_name('postgres_migrations')


def migration_files():
    return {int(p.name.split('_', 1)[0]): p for p in sorted(MIGRATIONS.glob('[0-9][0-9][0-9]_*.sql'))}


def migration_versions():
    return {version: hashlib.sha256(p.read_bytes()).hexdigest() for version, p in migration_files().items()}


def validate_runtime_role(db, role=None):
    # Also reject membership in unrelated roles (including predefined privileged roles).
    role = role or db.execute('SELECT session_user AS name').fetchone()[0]
    check = db.execute('SELECT rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication,rolinherit '
                       'FROM pg_roles WHERE rolname=%s', (role,)).fetchone()
    if check is None or tuple(check[k] for k in range(7)) != (True, False, False, False, False, False, True):
        raise RuntimeError('Unsafe PostgreSQL runtime role')
    members = db.execute('SELECT rolname FROM pg_roles WHERE rolname<>%s AND pg_has_role(%s::name,oid,\'MEMBER\')',
                         (role, role)).fetchall()
    if any(r[0] != 'bastion_runtime' for r in members):
        raise RuntimeError('Runtime role has additional role memberships')
    group = db.execute("SELECT rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication "
                       "FROM pg_roles WHERE rolname='bastion_runtime'").fetchone()
    if group is None or any(group[k] for k in range(6)):
        raise RuntimeError('Unsafe PostgreSQL runtime group')
    if db.execute("SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                  "JOIN pg_roles r ON r.oid=c.relowner WHERE n.nspname='bastion' "
                  "AND r.rolname IN (%s,'bastion_runtime')", (role,)).fetchone():
        raise RuntimeError('Runtime role owns storage objects')
    if db.execute("SELECT has_schema_privilege(%s,'bastion','CREATE') OR "
                  "has_table_privilege(%s,'bastion.tenant_roles','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')",
                  (role,role)).fetchone()[0]:
        raise RuntimeError('Runtime role can modify the tenant boundary')


def migrate(dsn):
    versions = migration_versions()
    with psycopg.connect(dsn) as db:
        if not db.execute('SELECT rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()[0]:
            raise RuntimeError('Migrations require a trusted database superuser in this lab profile')
        # Deployment administrator serializes schema changes cluster-wide per database.
        db.execute('SELECT pg_advisory_xact_lock(771826, 0)')
        db.execute('CREATE SCHEMA IF NOT EXISTS bastion')
        db.execute('REVOKE ALL ON SCHEMA bastion FROM PUBLIC')
        db.execute('CREATE TABLE IF NOT EXISTS bastion.storage_migrations '
                   '(version integer PRIMARY KEY,sha256 text NOT NULL,applied_at timestamptz NOT NULL DEFAULT now())')
        applied = dict(db.execute('SELECT version,sha256 FROM bastion.storage_migrations').fetchall())
        if any(versions.get(v) != sha for v, sha in applied.items()) or list(sorted(applied)) != list(range(1,len(applied)+1)):
            raise RuntimeError('Unknown or modified PostgreSQL migration')
        for version, path in migration_files().items():
            if version not in applied:
                db.execute(path.read_text(encoding='utf-8'))
                db.execute('INSERT INTO bastion.storage_migrations(version,sha256) VALUES(%s,%s)',
                           (version, versions[version]))
        db.execute('GRANT SELECT ON bastion.storage_migrations TO bastion_runtime')
    return versions


def bind(dsn, tenant, role):
    if not tenant or len(tenant) > 200:
        raise ValueError('Invalid tenant')
    with psycopg.connect(dsn) as db:
        validate_runtime_role(db, role)
        db.execute(sql.SQL('GRANT bastion_runtime TO {}').format(sql.Identifier(role)))
        db.execute('INSERT INTO bastion.tenant_roles(role_name,tenant) VALUES(%s,%s) ON CONFLICT DO NOTHING',
                   (role, tenant))
        actual = db.execute('SELECT tenant FROM bastion.tenant_roles WHERE role_name=%s', (role,)).fetchone()
        if actual[0] != tenant:
            raise RuntimeError('Existing login cannot be rebound to another tenant')
        validate_runtime_role(db, role)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('migrate')
    b = sub.add_parser('bind')
    b.add_argument('--tenant', required=True)
    b.add_argument('--role', required=True)
    args = parser.parse_args()
    dsn = os.environ.get('BASTION_ADMIN_DSN')
    if not dsn:
        parser.error('Set BASTION_ADMIN_DSN in the environment')
    try:
        if args.command == 'migrate':
            print('Applied PostgreSQL migration versions:', ', '.join(map(str, migrate(dsn))))
        else:
            bind(dsn, args.tenant, args.role)
            print('Role bound to tenant')
    except (psycopg.Error, RuntimeError, ValueError):
        parser.exit(1, 'PostgreSQL administration failed; check role/schema configuration\n')


if __name__ == '__main__':
    main()
