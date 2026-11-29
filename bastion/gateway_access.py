"""Certificate-pinned, single-use collector enrollment. Trusted issuance is offline."""
import hashlib
import re
import secrets
import sqlite3
import time
from .core import Problem, exact_fields, require

FINGERPRINT = re.compile(r'[0-9a-f]{64}')


def require_lab(db, p):
    require(not db.execute('SELECT 1 FROM gateway_collectors WHERE tenant=? AND collector_id=?',
                           (p['tenant'], p['id'])).fetchone(),
            'mtls_required', 'Для этого коллектора требуется mTLS', 401)


def require_live(db, p):
    if not p.get('gateway_fingerprint'):
        return require_lab(db, p)
    row = db.execute('SELECT * FROM gateway_collectors WHERE tenant=? AND collector_id=?',
                     (p['tenant'], p['id'])).fetchone()
    require(row and row['state'] == 'active' and row['fingerprint'] == p['gateway_fingerprint']
            and row['revision'] == p['gateway_revision'],
            'unauthorized', 'Сертификат не активен', 401)


class Enrollment:
    def __init__(self, store, tenant):
        require(isinstance(tenant, str) and 0 < len(tenant) <= 200)
        require(getattr(store, 'tenant', tenant) == tenant)
        self.store, self.tenant = store, tenant

    def actor(self):
        return {'tenant': self.tenant, 'subject': 'gateway-administrator'}

    def identity(self, db, collector_id):
        row = db.execute("SELECT * FROM identities WHERE tenant=? AND id=? AND role='collector' "
                         "AND auth_method='lab' AND revoked=0 AND expires>?",
                         (self.tenant, collector_id, time.time())).fetchone()
        require(row, 'unauthorized', 'Коллектор не активен', 401)
        return dict(row)

    def issue(self, collector_id, fingerprint, ttl=600):
        require(isinstance(fingerprint, str) and FINGERPRINT.fullmatch(fingerprint))
        require(type(ttl) is int and 30 <= ttl <= 3600)
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        try:
            with self.store.tx() as db:
                self.identity(db, collector_id)
                require(db.execute('SELECT 1 FROM sources WHERE tenant=? AND collector_id=? AND enabled=1',
                                   (self.tenant, collector_id)).fetchone(),
                        'source_required', 'Сначала зарегистрируйте активный источник', 409)
                db.execute("INSERT INTO gateway_collectors(tenant,collector_id,fingerprint,state,enrollment_hash,expires,revision) "
                           "VALUES(?,?,?,'pending',?,?,1) ON CONFLICT(tenant,collector_id) DO UPDATE SET "
                           "fingerprint=excluded.fingerprint,state='pending',enrollment_hash=excluded.enrollment_hash,"
                           "expires=excluded.expires,revision=gateway_collectors.revision+1",
                           (self.tenant, collector_id, fingerprint, digest, time.time()+ttl))
                self.store.audit(db, self.actor(), 'gateway.enrollment_issued', collector_id,
                                 {'fingerprint': fingerprint, 'ttl': ttl})
        except sqlite3.IntegrityError:
            raise Problem(409, 'certificate_conflict', 'Сертификат уже привязан к другому коллектору') from None
        return token

    def enroll(self, fingerprint, body):
        exact_fields(body, ['code'], ['code'])
        code = body['code']
        require(isinstance(code, str) and 1 <= len(code) <= 128 and code.isascii())
        digest = hashlib.sha256(code.encode()).hexdigest()
        with self.store.tx() as db:
            row = db.execute('SELECT * FROM gateway_collectors WHERE tenant=? AND fingerprint=?',
                             (self.tenant, fingerprint)).fetchone()
            require(row and row['state'] == 'pending' and row['expires'] > time.time()
                    and secrets.compare_digest(row['enrollment_hash'] or '', digest),
                    'unauthorized', 'Подключение не подтверждено', 401)
            self.identity(db, row['collector_id'])
            db.execute("UPDATE gateway_collectors SET state='active',enrollment_hash=NULL,expires=0,revision=revision+1 "
                       'WHERE tenant=? AND collector_id=?', (self.tenant, row['collector_id']))
            self.store.audit(db, self.actor(), 'gateway.enrolled', row['collector_id'], {'fingerprint': fingerprint})
            return {'enrolled': True, 'collector_id': row['collector_id']}

    def principal(self, fingerprint):
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM gateway_collectors WHERE tenant=? AND fingerprint=? AND state='active'",
                             (self.tenant, fingerprint)).fetchone()
            require(row, 'unauthorized', 'Сертификат не активен', 401)
            return self.identity(db, row['collector_id']) | {'gateway_fingerprint': fingerprint,
                                                              'gateway_revision': row['revision']}

    def revoke(self, collector_id):
        with self.store.tx() as db:
            count = db.execute("UPDATE gateway_collectors SET state='revoked',enrollment_hash=NULL,expires=0,"
                               "revision=revision+1 WHERE tenant=? AND collector_id=? AND state<>'revoked'",
                               (self.tenant, collector_id)).rowcount
            require(count == 1, 'not_found', 'Активная привязка не найдена', 404)
            self.store.audit(db, self.actor(), 'gateway.revoked', collector_id)

    def status(self):
        with self.store.connect() as db:
            return [dict(row) for row in db.execute(
                'SELECT collector_id,fingerprint,state,expires,revision FROM gateway_collectors WHERE tenant=? '
                'ORDER BY collector_id', (self.tenant,))]
