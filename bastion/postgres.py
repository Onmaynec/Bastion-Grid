"""Optional PostgreSQL storage profile; one database login is bound to one tenant."""
import re
import sqlite3
from contextlib import contextmanager

import psycopg
from psycopg_pool import ConnectionPool, PoolTimeout

from .core import Store, require
from .operations import Capacity, DEFAULT_MAX_STORED_EVENTS, DEFAULT_MAX_EVENT_BYTES
from .pg_admin import migration_versions, validate_runtime_role


class Row(dict):
    """Support the name and positional access used by the SQLite domain code."""
    def __getitem__(self, key):
        return tuple(self.values())[key] if isinstance(key, int) else super().__getitem__(key)


def row_factory(cursor):
    names = [column.name for column in cursor.description] if cursor.description else []
    return lambda values: Row(zip(names, values))


class Cursor:
    def __init__(self, cursor, returning=False):
        self.cursor = cursor
        self.rowcount = cursor.rowcount
        self.lastrowid = cursor.fetchone()[0] if returning else None

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()

    def __iter__(self):
        return iter(self.cursor)


def translate(query):
    # All statements are internal constants; caller values are bound separately.
    def extract(match):
        column,field = match.groups()
        expression = "(" + column + "::jsonb #>> '{" + field.replace('.', ',') + "}')"
        return expression + '::double precision' if field == 'expires_at' else expression
    return re.sub(r"json_extract\(((?:[a-z]\.)?body),'\$\.([a-z_.]+)'\)", extract, query).replace('?', '%s')


class Connection:
    def __init__(self, raw):
        self.raw = raw

    def execute(self, query, params=()):
        if query.strip().upper() == 'BEGIN':
            return None  # The outer connection context owns the snapshot.
        returning = query.startswith('INSERT INTO events(tenant,')
        try:
            cursor = self.raw.execute(translate(query) + (' RETURNING seq' if returning else ''), params)
            return Cursor(cursor, returning)
        except psycopg.IntegrityError:
            raise sqlite3.IntegrityError('PostgreSQL integrity violation') from None
        except psycopg.Error:
            raise sqlite3.OperationalError('PostgreSQL statement failed') from None


class PostgresStore(Store):
    storage_profile = 'postgresql'
    migration_backup = None

    def __init__(self, dsn, tenant, *, pool_size=8, max_stored_events=DEFAULT_MAX_STORED_EVENTS, max_event_bytes=DEFAULT_MAX_EVENT_BYTES):
        require(isinstance(tenant, str) and 0 < len(tenant) <= 200, message='A bound tenant is required')
        self.tenant = tenant
        self.path = None
        self.capacity = Capacity(max_stored_events=max_stored_events,max_event_bytes=max_event_bytes)
        self.pool = ConnectionPool(dsn, min_size=1, max_size=pool_size, timeout=10, open=False,
                                   kwargs={'autocommit': True, 'row_factory': row_factory,
                                           'options': '-c search_path=bastion,pg_catalog -c statement_timeout=15000'})
        try:
            self.pool.open(wait=True, timeout=12)
            with self.pool.connection() as raw:
                validate_runtime_role(raw)
                actual = raw.execute('SELECT bastion.bound_tenant() AS tenant').fetchone()['tenant']
                if actual != tenant:
                    raise RuntimeError('Database login is not bound to the requested tenant')
                versions = dict((r['version'], r['sha256']) for r in raw.execute(
                    'SELECT version,sha256 FROM bastion.storage_migrations'))
                if versions != migration_versions():
                    raise RuntimeError('PostgreSQL migrations are missing, incompatible or modified')
        except (psycopg.Error, PoolTimeout):
            self.close()
            raise RuntimeError('PostgreSQL connection or schema validation failed') from None
        except BaseException:
            self.close()
            raise
        self._init_components()

    @contextmanager
    def _transaction(self, write):
        try:
            with self.pool.connection() as raw, raw.transaction():
                if write:
                    # Preserve the SQLite domain's serialized write semantics per tenant.
                    raw.execute('SELECT pg_advisory_xact_lock(771826, hashtext(bastion.bound_tenant()))')
                else:
                    raw.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
                yield Connection(raw)
        except psycopg.IntegrityError:
            raise sqlite3.IntegrityError('PostgreSQL integrity violation') from None
        except (psycopg.Error, PoolTimeout):
            raise sqlite3.OperationalError('PostgreSQL transaction failed') from None

    def connect(self):
        return self._transaction(False)

    def tx(self):
        return self._transaction(True)

    def close(self):
        self.pool.close()
