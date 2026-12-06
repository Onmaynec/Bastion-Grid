"""Leased at-least-once delivery to a separate durable laboratory broker.

The source transaction never waits on broker IO. Consumer idempotency is keyed by
tenant/stream/logical message ID, not by an attempt or a local sequence alone.
"""
import hashlib
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from .core import canonical, digest, require, uid

MAX_ATTEMPTS = 5
LEASE_SECONDS = 30


class PoisonMessage(ValueError):
    pass


class JournalBroker:
    """Independent SQLite sink; the receipt is returned only after FULL commit."""
    def __init__(self, path, tenant):
        self.path = Path(path).resolve()
        self.tenant = tenant
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.tx(create=True) as db:
            existing = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if existing and not {'broker_metadata','messages'} <= existing:
                raise ValueError('Not a broker database')
            db.execute('CREATE TABLE IF NOT EXISTS broker_metadata(tenant TEXT PRIMARY KEY,broker_id TEXT NOT NULL)')
            rows = db.execute('SELECT tenant,broker_id FROM broker_metadata').fetchall()
            if not rows:
                self.broker_id = uid()
                db.execute('INSERT INTO broker_metadata VALUES(?,?)', (tenant, self.broker_id))
            else:
                if len(rows) != 1 or rows[0][0] != tenant:
                    raise ValueError('Broker belongs to another tenant')
                self.broker_id = rows[0][1]
            db.execute('CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,content_hash TEXT NOT NULL,payload TEXT NOT NULL)')
        self.path.chmod(0o600)

    @contextmanager
    def tx(self, create=False):
        uri = self.path.as_uri() + ('?mode=rwc' if create else '?mode=rw')
        with closing(sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def check_binding(self, db):
        row = db.execute('SELECT tenant,broker_id FROM broker_metadata').fetchall()
        if row != [(self.tenant,self.broker_id)]:
            raise OSError('broker replaced')

    def publish(self, message):
        if message.get('tenant') != self.tenant:
            raise PoisonMessage('tenant')
        receipt = digest(message)
        content = canonical(message)
        with self.tx() as db:
            self.check_binding(db)
            old = db.execute('SELECT content_hash,payload FROM messages WHERE id=?', (message['id'],)).fetchone()
            if old:
                if old != (receipt, content):
                    raise PoisonMessage('conflicting message')
            else:
                db.execute('INSERT INTO messages VALUES(?,?,?)', (message['id'], receipt, content))
        return receipt

    def count(self):
        with self.tx() as db:
            self.check_binding(db)
            return db.execute('SELECT COUNT(*) FROM messages').fetchone()[0]


class Dispatcher:
    def __init__(self, store, tenant, broker=None):
        require(isinstance(tenant, str) and 0 < len(tenant) <= 200)
        require(getattr(store, 'tenant', tenant) == tenant)
        self.store, self.tenant, self.broker = store, tenant, broker
        if broker:
            require(broker.tenant == tenant)
            with store.tx() as db:
                db.execute('INSERT INTO delivery_target VALUES(?,?) ON CONFLICT(tenant) DO NOTHING', (tenant, broker.broker_id))
                current = db.execute('SELECT broker_id FROM delivery_target WHERE tenant=?', (tenant,)).fetchone()
                require(current[0] == broker.broker_id, 'broker_mismatch',
                        'Тенант уже привязан к другому логическому брокеру; восстановите исходный журнал', 409)

    def claim(self):
        with self.store.tx() as db:
            now = time.time()
            # Recover expired leases; bounded attempts including crashes. Never delete a payload.
            # Expired exhausted leases cannot starve healthy messages.
            db.execute("UPDATE delivery_queue SET state='dead',error_code='lease_exhausted',lease=NULL,lease_until=NULL,"
                       "revision=revision+1 WHERE tenant=? AND state='leased' AND lease_until<=? AND attempts>=?",
                       (self.tenant, now, MAX_ATTEMPTS))
            row = db.execute("SELECT * FROM delivery_queue WHERE tenant=? AND "
                             "((state IN ('pending','retry') AND due<=?) OR "
                             "(state='leased' AND lease_until<=? AND attempts<?)) "
                             "ORDER BY due,seq,stream LIMIT 1",
                             (self.tenant, now, now, MAX_ATTEMPTS)).fetchone()
            if not row:
                return None
            lease = uid()
            db.execute("UPDATE delivery_queue SET state='leased',lease=?,lease_until=?,attempts=attempts+1,"
                       "revision=revision+1 WHERE tenant=? AND stream=? AND seq=?",
                       (lease, now+LEASE_SECONDS, self.tenant, row['stream'], row['seq']))
            return dict(row) | {'lease': lease, 'lease_until': now+LEASE_SECONDS, 'attempts': row['attempts']+1}

    def message(self, claim):
        stream, seq = claim['stream'], claim['seq']
        with self.store.connect() as db:
            if stream == 'audit' and self.store.storage_profile == 'postgresql':
                row = db.execute('SELECT a.body,a.hash,a.prev_hash,o.payload,o.audit_hash FROM audit a JOIN outbox o '
                                 'ON a.tenant=o.tenant AND a.seq=o.audit_seq WHERE a.tenant=? AND a.seq=?',
                                 (self.tenant, seq)).fetchone()
                if not row or row['body'] != row['payload'] or row['hash'] != row['audit_hash']:
                    raise PoisonMessage('audit outbox mismatch')
            else:
                table = 'events' if stream == 'event' else 'audit'
                row = db.execute(f'SELECT * FROM {table} WHERE tenant=? AND seq=?', (self.tenant, seq)).fetchone()
            if not row:
                raise PoisonMessage('missing message')
            try:
                payload = json.loads(row['body'])
                if payload['tenant_id'] != self.tenant:
                    raise ValueError('tenant')
                if stream == 'event':
                    if hashlib.sha256(row['body'].encode()).hexdigest() != row['envelope_digest']:
                        raise ValueError('event envelope digest mismatch')
                    logical = [payload['source_id'], payload['event_id']]
                    integrity = {'event_digest': row['digest']}
                else:
                    if hashlib.sha256((row['prev_hash']+canonical(payload)).encode()).hexdigest() != row['hash']:
                        raise ValueError('audit digest mismatch')
                    logical = [payload['id']]
                    integrity = {'audit_hash': row['hash'], 'prev_hash': row['prev_hash']}
                return {'id': digest([self.tenant,stream,logical]), 'tenant': self.tenant, 'stream': stream,
                        'sequence': seq, 'body': payload, 'integrity': integrity}
            except (ValueError, KeyError, TypeError, UnicodeError, RecursionError):
                raise PoisonMessage('invalid payload') from None

    def finish(self, claim, receipt=None, error=None, permanent=False):
        state = 'done' if receipt else 'dead' if permanent or claim['attempts'] >= MAX_ATTEMPTS else 'retry'
        with self.store.tx() as db:
            now = time.time()
            due = 0 if state in ('done','dead') else now + min(300, 2**claim['attempts'])
            updated = db.execute("UPDATE delivery_queue SET state=?,due=?,lease=NULL,lease_until=NULL,error_code=?,"
                                 "receipt=?,revision=revision+1 WHERE tenant=? AND stream=? AND seq=? "
                                 "AND state='leased' AND lease=? AND lease_until>?",
                                 (state, due, error, receipt, self.tenant, claim['stream'], claim['seq'],
                                  claim['lease'], now)).rowcount
        return updated == 1

    def run(self, limit=100):
        require(self.broker is not None)
        require(type(limit) is int and 1 <= limit <= 1000)
        result = {'delivered':0, 'failed':0, 'stale':0}
        for _ in range(limit):
            claim = self.claim()
            if not claim:
                break
            try:
                message = self.message(claim)
                receipt = self.broker.publish(message)
                if receipt != digest(message):
                    raise OSError('invalid receipt')
            except PoisonMessage:
                good = self.finish(claim, error='poison_message', permanent=True)
                result['failed' if good else 'stale'] += 1
            except (OSError, sqlite3.Error, TimeoutError):
                good = self.finish(claim, error='broker_unavailable')
                result['failed' if good else 'stale'] += 1
            else:
                good = self.finish(claim, receipt=receipt)
                result['delivered' if good else 'stale'] += 1
        return result

    def status(self, p=None):
        with (self.store.read(p) if p is not None else self.store.connect()) as db:
            rows = db.execute('SELECT stream,state,COUNT(*) AS n FROM delivery_queue WHERE tenant=? GROUP BY stream,state',
                              (self.tenant,)).fetchall()
            counts = {s: dict.fromkeys(('pending','leased','retry','dead','done'), 0) for s in ('event','audit')}
            for row in rows:
                counts[row['stream']][row['state']] = row['n']
            target = db.execute('SELECT broker_id FROM delivery_target WHERE tenant=?', (self.tenant,)).fetchone()
            dead = db.execute("SELECT stream,seq,attempts,error_code,revision FROM delivery_queue WHERE tenant=? "
                              "AND state='dead' ORDER BY stream,seq LIMIT 100", (self.tenant,)).fetchall()
            return {'tenant':self.tenant, 'counts':counts, 'bound':target is not None,
                    'dead_letters':[dict(row) for row in dead], 'max_attempts':MAX_ATTEMPTS}

    def retry(self, stream, seq, revision, reason):
        require(stream in ('event','audit') and type(seq) is int and seq>0 and type(revision) is int)
        require(isinstance(reason,str) and 1<=len(reason.strip())<=1000)
        with self.store.tx() as db:
            count = db.execute("UPDATE delivery_queue SET state='pending',attempts=0,due=0,error_code=NULL,receipt=NULL,"
                               "revision=revision+1 WHERE tenant=? AND stream=? AND seq=? AND state='dead' AND revision=?",
                               (self.tenant,stream,seq,revision)).rowcount
            require(count==1,'version_conflict','DLQ запись отсутствует или изменилась',409)
            self.store.audit(db, {'tenant':self.tenant,'subject':'outbox-administrator'}, 'outbox.requeued',
                             f'{stream}:{seq}', {'reason':reason,'revision':revision+1})
