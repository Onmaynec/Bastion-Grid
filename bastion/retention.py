"""Opt-in local retention. Archive first; explicit digest-confirmed prune later.

Audit, evidence, linked events and unfinished delivery are never deleted.
Archive files are external operator-owned copies, not a trusted remote anchor.
"""
import hashlib
import json
import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

from .core import ZERO, Problem, canonical, digest, require, text_field, uid, utc
from .analytics import timestamp

MAX_ROWS = 100
MAX_ARCHIVE_BYTES = 16 * 1024 * 1024
STREAMS = {'event': 'events_days', 'audit': 'audit_delivery_days'}
PROTECTED = ('audit', 'evidence', 'sbom', 'incidents', 'referenced_events', 'unfinished_delivery')
FORMAT = 'bastion-retention-v1'


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def is_hash(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def integer(value, low=0, high=9223372036854775807):
    return type(value) is int and low <= value <= high


def policy_in(db, tenant):
    row = db.execute('SELECT version,events_days,audit_delivery_days FROM retention_policy WHERE tenant=?', (tenant,)).fetchone()
    return dict(row) if row else {'version': 0, 'events_days': 0, 'audit_delivery_days': 0}


def checkpoint(db, tenant, through=None):
    """Stream and validate the full audit prefix, independent of evidence bundle size."""
    hasher = hashlib.sha256()
    hasher.update(canonical(['bastion-evidence-v2', tenant]).encode() + b'\n')
    previous, sequence = ZERO, 0
    found=None
    for row in db.execute('SELECT seq,body,prev_hash,hash FROM audit WHERE tenant=? ORDER BY seq',(tenant,)):
        try:
            body = json.loads(row['body'])
            valid = (row['seq'] > sequence and body['tenant_id'] == tenant and
                     row['prev_hash'] == previous and row['hash'] == sha256((previous+canonical(body)).encode()))
        except (ValueError, KeyError, TypeError, RecursionError):
            valid = False
        require(valid, 'audit_integrity', 'Цепочка аудита повреждена; очистка запрещена', 409)
        sequence, previous = row['seq'], row['hash']
        hasher.update(canonical([sequence, previous]).encode()+b'\n')
        if sequence==through:
            found={'sequence':sequence,'hash':previous,'digest':hasher.hexdigest()}
    require(through is None or found is not None,'checkpoint_mismatch','Контрольная точка отсутствует',409)
    return found if through is not None else {'sequence':sequence,'hash':previous,'digest':hasher.hexdigest()}


def cutoff_text(now, days):
    return datetime.fromtimestamp(now-days*86400, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


def candidates(db, tenant, stream, days, now, limit, specific=None):
    if not days:
        return []
    if stream == 'event':
        query = """SELECT e.seq FROM events e JOIN delivery_queue q
          ON q.tenant=e.tenant AND q.stream='event' AND q.seq=e.seq
          WHERE e.tenant=? AND e.processed=1 AND e.work_state='done'
          AND e.accepted_at>0 AND e.accepted_at<=?
          AND NOT EXISTS (SELECT 1 FROM detections d WHERE d.tenant=e.tenant AND d.event_seq=e.seq)
          AND NOT EXISTS (SELECT 1 FROM objects o WHERE o.tenant=e.tenant AND o.kind='alerts'
                         AND CAST(json_extract(o.body,'$.event_seq') AS TEXT)=CAST(e.seq AS TEXT))
          AND NOT EXISTS (SELECT 1 FROM retention_holds h WHERE h.tenant=e.tenant AND h.active=1
              AND (h.scope='tenant' OR (h.scope='event' AND h.resource=CAST(e.seq AS TEXT))
                OR (h.scope='asset' AND h.resource=json_extract(e.body,'$.asset_id'))))"""
        args = (tenant, now-days*86400)
    else:
        query = """SELECT e.seq FROM audit e JOIN delivery_queue q
          ON q.tenant=e.tenant AND q.stream='audit' AND q.seq=e.seq
          WHERE e.tenant=? AND json_extract(e.body,'$.time')<=?
          AND NOT EXISTS (SELECT 1 FROM retention_holds h WHERE h.tenant=e.tenant AND h.active=1)"""
        args = (tenant, cutoff_text(now,days))
    query += " AND q.state='done' AND q.receipt IS NOT NULL AND q.lease IS NULL AND q.lease_until IS NULL"
    if specific is not None:
        query += ' AND e.seq=?'
        args += (specific,)
    return [r['seq'] for r in db.execute(query+' ORDER BY e.seq LIMIT ?', (*args,limit))]


def validate_record(tenant, stream, record):
    """Validate persisted payload and the exact durable broker receipt."""
    try:
        require(isinstance(record, dict) and set(record)=={'payload','delivery'}, 'invalid_archive')
        row, queue = record['payload'], record['delivery']
        body = json.loads(row['body'])
        seq = row['seq']
        valid = (integer(seq,1) and row['tenant']==tenant and body['tenant_id']==tenant
                 and queue['tenant']==tenant and queue['stream']==stream and queue['seq']==seq
                 and queue['state']=='done' and queue['lease'] is None and queue['lease_until'] is None
                 and is_hash(queue['receipt']))
        if stream == 'event':
            valid = (valid and row['processed']==1 and row['work_state']=='done' and
                     body['source_id']==row['source_id'] and body['event_id']==row['event_id'] and
                     is_hash(row['digest']) and row['envelope_digest']==sha256(row['body'].encode()))
            logical = [row['source_id'],row['event_id']]
            integrity = {'event_digest':row['digest']}
        else:
            timestamp(body['time'])
            valid = valid and row['hash']==sha256((row['prev_hash']+canonical(body)).encode())
            logical = [body['id']]
            integrity = {'audit_hash':row['hash'],'prev_hash':row['prev_hash']}
        message = {'id':digest([tenant,stream,logical]),'tenant':tenant,'stream':stream,
                   'sequence':seq,'body':body,'integrity':integrity}
        valid = valid and digest(message)==queue['receipt']
    except (KeyError, ValueError, TypeError, AttributeError, RecursionError, UnicodeError):
        valid = False
    require(valid,'archive_integrity','Payload или подтверждение доставки не прошло проверку',409)
    return seq


def record_in(db, tenant, stream, seq, postgres=False):
    table = 'events' if stream=='event' else 'audit'
    payload = db.execute(f'SELECT * FROM {table} WHERE tenant=? AND seq=?', (tenant,seq)).fetchone()
    delivery = db.execute('SELECT * FROM delivery_queue WHERE tenant=? AND stream=? AND seq=?', (tenant,stream,seq)).fetchone()
    require(payload is not None and delivery is not None, 'stale_archive','Запись изменилась или отсутствует',409)
    if postgres and stream=='audit':
        outbox = db.execute('SELECT payload,audit_hash FROM outbox WHERE tenant=? AND audit_seq=?',(tenant,seq)).fetchone()
        require(outbox is not None and outbox['payload']==payload['body'] and outbox['audit_hash']==payload['hash'],
                'archive_integrity','PostgreSQL outbox не соответствует аудиту',409)
    record = {'payload':dict(payload),'delivery':dict(delivery)}
    validate_record(tenant,stream,record)
    return record


def load_archive(path, expected_sha):
    require(is_hash(expected_sha),'invalid_hash','Укажите точный SHA-256 архива')
    require(stat.S_ISREG(Path(path).stat().st_mode),'invalid_archive','Архив должен быть обычным файлом')
    with open(path,'rb') as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode),'invalid_archive','Архив должен быть обычным файлом')
        raw = f.read(MAX_ARCHIVE_BYTES+1)
    require(len(raw)<=MAX_ARCHIVE_BYTES,'archive_limit','Архив больше 16 МиБ',413)
    require(sha256(raw)==expected_sha,'archive_integrity','SHA-256 архива не совпадает',409)
    try:
        doc = json.loads(raw)
        require(isinstance(doc,dict) and set(doc)=={'format','tenant','id','stream','policy','created_at','checkpoint','records'},
                'invalid_archive')
        require(doc['format']==FORMAT and doc['stream'] in STREAMS and
                isinstance(doc['tenant'],str) and 0<len(doc['tenant'])<=200 and
                isinstance(doc['id'],str) and len(doc['id'])==36,'invalid_archive')
        require(isinstance(doc['policy'],dict) and set(doc['policy'])=={'version','events_days','audit_delivery_days'} and
                integer(doc['policy']['version'],1) and all(integer(doc['policy'][k],0,3650) for k in STREAMS.values())
                and doc['policy'][STREAMS[doc['stream']]]>0,'invalid_archive')
        point=doc['checkpoint']
        require(isinstance(point,dict) and set(point)=={'sequence','hash','digest'} and
                integer(point['sequence'],1) and is_hash(point['hash']) and is_hash(point['digest']),'invalid_archive')
        timestamp(doc['created_at'])
        records = doc['records']
        require(isinstance(records,list) and 1<=len(records)<=MAX_ROWS,'invalid_archive')
        ids=[validate_record(doc['tenant'],doc['stream'],rec) for rec in records]
        require(ids==sorted(set(ids)) and (doc['stream']!='audit' or ids[-1]<=point['sequence']), 'invalid_archive')
        require(raw==canonical(doc).encode()+b'\n','invalid_archive','Требуется исходный канонический архив')
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError, UnicodeError):
        raise Problem(400,'invalid_archive','Некорректный архив') from None
    return doc


def publish_archive(path, doc):
    raw=canonical(doc).encode()+b'\n'
    require(len(raw)<=MAX_ARCHIVE_BYTES,'archive_limit','Архив больше 16 МиБ; уменьшите limit',413)
    # Exclusive creation; a crash may leave an incomplete file, never a valid
    # confirmation. No replace/overwrite. Flush before returning its digest.
    path=Path(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if os.name=='posix':
            directory=os.open(path.parent,os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        expected=sha256(raw)
        load_archive(path,expected)
        return expected
    except BaseException:
        # Keep a partial file for diagnosis; never report success or prune.
        raise


class Retention:
    def __init__(self,store):
        self.store=store

    def _guard(self,p):
        self.store.authorize(p,'identity')
        require(getattr(self.store,'tenant',p['tenant'])==p['tenant'],'forbidden',status=403)

    def _live(self,db,p):
        self.store.live_principal(db,p)
        require(db.execute('SELECT 1 FROM identities WHERE tenant=? LIMIT 1',(p['tenant'],)).fetchone() is not None,
                'not_found','Тенант не существует',404)

    def status(self,p):
        self._guard(p)
        with self.store.read(p) as db:
            self._live(db,p)
            tenant=p['tenant']
            counts={r['stream']:r['n'] for r in db.execute('SELECT stream,COUNT(*) AS n FROM retention_tombstones WHERE tenant=? GROUP BY stream',(tenant,))}
            holds=db.execute('SELECT scope,resource,active,version,reason FROM retention_holds WHERE tenant=? AND active=1 ORDER BY scope,resource LIMIT 100',(tenant,)).fetchall()
            active=db.execute('SELECT COUNT(*) FROM retention_holds WHERE tenant=? AND active=1',(tenant,)).fetchone()[0]
            return {'tenant':tenant,'policy':policy_in(db,tenant),'protected':list(PROTECTED),
                    'usage':self.store.capacity.usage(db,tenant),'archived_events':counts.get('event',0),
                    'archived_audit_deliveries':counts.get('audit',0),'active_holds':active,
                    'holds':[dict(h) for h in holds],'holds_truncated':active>len(holds)}

    def configure(self,p,*,events_days,audit_delivery_days,version,reason):
        self._guard(p)
        require(all(integer(x,0,3650) for x in (events_days,audit_delivery_days)) and integer(version))
        reason=text_field({'reason':reason},'reason',1000)
        with self.store.tx() as db:
            self._live(db,p)
            tenant=p['tenant']
            old=policy_in(db,tenant)
            require(old['version']==version,'version_conflict','Политика уже изменилась',409)
            new={'version':version+1,'events_days':events_days,'audit_delivery_days':audit_delivery_days}
            db.execute('INSERT INTO retention_policy VALUES(?,?,?,?) ON CONFLICT(tenant) DO UPDATE SET '
                       'version=excluded.version,events_days=excluded.events_days,audit_delivery_days=excluded.audit_delivery_days',
                       (tenant,new['version'],events_days,audit_delivery_days))
            self.store.audit(db,p,'retention.policy_changed',tenant,{'previous':old,'policy':new,'reason':reason})
            return new

    def hold(self,p,scope,resource,*,active,version,reason):
        self._guard(p)
        require(scope in ('tenant','asset','event') and type(active) is bool and integer(version))
        reason=text_field({'reason':reason},'reason',1000)
        require(isinstance(resource,str) and 0<len(resource)<=200)
        require(scope!='tenant' or resource=='*')
        require(scope!='event' or (resource.isascii() and resource.isdecimal() and len(resource)<=19 and
                                   integer(int(resource),1) and str(int(resource))==resource))
        with self.store.tx() as db:
            self._live(db,p)
            tenant=p['tenant']
            old=db.execute('SELECT active,version FROM retention_holds WHERE tenant=? AND scope=? AND resource=?',
                           (tenant,scope,resource)).fetchone()
            require((old['version'] if old else 0)==version,'version_conflict','Legal hold уже изменён',409)
            require((active and (old is None or old['active']==0)) or (not active and old and old['active']==1),
                    'invalid_state','Недопустимый переход legal hold',409)
            if active and scope=='asset':
                self.store.get(db,p,'assets',resource)
            if active and scope=='event':
                require(db.execute('SELECT 1 FROM events WHERE tenant=? AND seq=?',(tenant,int(resource))).fetchone()
                        is not None,'not_found','Событие отсутствует или архивировано',404)
            db.execute('INSERT INTO retention_holds VALUES(?,?,?,?,?,?) ON CONFLICT(tenant,scope,resource) DO UPDATE SET '
                       'active=excluded.active,version=excluded.version,reason=excluded.reason',
                       (tenant,scope,resource,int(active),version+1,reason))
            result={'scope':scope,'resource':resource,'active':int(active),'version':version+1,'reason':reason}
            self.store.audit(db,p,'retention.hold_set' if active else 'retention.hold_released',scope+':'+resource,result)
            return result

    def _selection(self,db,p,stream,limit):
        require(stream in STREAMS and integer(limit,1,MAX_ROWS))
        self._live(db,p)
        tenant=p['tenant']
        policy=policy_in(db,tenant)
        seqs=candidates(db,tenant,stream,policy[STREAMS[stream]],time.time(),limit)
        records=[record_in(db,tenant,stream,seq,self.store.storage_profile=='postgresql') for seq in seqs]
        return policy,records

    def plan(self,p,stream,limit=MAX_ROWS):
        self._guard(p)
        with self.store.read(p) as db:
            policy,records=self._selection(db,p,stream,limit)
        return {'policy':policy,'stream':stream,'sequences':[r['payload']['seq'] for r in records],
                'row_count':len(records),'payload_bytes':sum(len(r['payload']['body'].encode()) for r in records),
                'dry_run':True}

    def archive(self,p,stream,path,limit=MAX_ROWS):
        self._guard(p)
        with self.store.read(p) as db:
            policy,records=self._selection(db,p,stream,limit)
            require(records,'nothing_to_archive','Нет подходящих записей',409)
            doc={'format':FORMAT,'tenant':p['tenant'],'id':uid(),'stream':stream,'policy':policy,
                 'created_at':utc(),'checkpoint':checkpoint(db,p['tenant']),'records':records}
        expected=publish_archive(path,doc)
        return {'id':doc['id'],'stream':stream,'row_count':len(records),'sha256':expected,
                'checkpoint':doc['checkpoint'],'deleted':0}

    def prune(self,p,path,expected_sha,reason):
        self._guard(p)
        reason=text_field({'reason':reason},'reason',1000)
        doc=load_archive(path,expected_sha)
        tenant,stream=p['tenant'],doc['stream']
        require(doc['tenant']==tenant,'forbidden','Архив другого тенанта',403)
        with self.store.tx() as db:
            self._live(db,p)
            require(checkpoint(db,tenant,doc['checkpoint']['sequence'])==doc['checkpoint'],
                    'checkpoint_mismatch','Контрольная точка не совпадает',409)
            prior=db.execute('SELECT sha256,row_count FROM retention_archives WHERE tenant=? AND id=?',(tenant,doc['id'])).fetchone()
            if prior:
                require(prior['sha256']==expected_sha and prior['row_count']==len(doc['records']),
                        'archive_conflict','Архив с таким ID уже использован',409)
                for rec in doc['records']:
                    seq=rec['payload']['seq']
                    marker=db.execute('SELECT archive_id FROM retention_tombstones WHERE tenant=? AND stream=? AND seq=?',(tenant,stream,seq)).fetchone()
                    require(marker is not None and marker['archive_id']==doc['id'] and
                            db.execute('SELECT 1 FROM delivery_queue WHERE tenant=? AND stream=? AND seq=?',
                                       (tenant,stream,seq)).fetchone() is None and
                            (stream!='event' or db.execute('SELECT 1 FROM events WHERE tenant=? AND seq=?',(tenant,seq)).fetchone() is None),
                            'archive_conflict','Маркер архива отсутствует или запись восстановлена',409)
                return {'id':doc['id'],'deleted':0,'duplicate':True,'archived':len(doc['records'])}
            policy=policy_in(db,tenant)
            require(policy==doc['policy'],'stale_archive','Политика retention изменилась',409)
            days=policy[STREAMS[stream]]
            for rec in doc['records']:
                seq=rec['payload']['seq']
                require(candidates(db,tenant,stream,days,time.time(),1,seq)==[seq],
                        'retention_protected','Запись защищена, удерживается или изменилась',409)
                live=record_in(db,tenant,stream,seq,self.store.storage_profile=='postgresql')
                require(canonical(live)==canonical(rec),'stale_archive','Запись отличается от архива',409)
            # Verify readable bytes immediately again before writing any tombstone.
            require(load_archive(path,expected_sha)==doc,'archive_integrity',status=409)
            point=doc['checkpoint']
            db.execute('INSERT INTO retention_archives VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (tenant,doc['id'],stream,expected_sha,point['sequence'],point['hash'],point['digest'],
                        policy['version'],len(doc['records']),doc['created_at']))
            for rec in doc['records']:
                row,queue=rec['payload'],rec['delivery']
                seq=row['seq']
                identifiers=(row['source_id'],row['event_id'],row['digest']) if stream=='event' else ('','','')
                db.execute('INSERT INTO retention_tombstones VALUES(?,?,?,?,?,?,?)',(tenant,stream,seq,*identifiers,doc['id']))
                if self.store.storage_profile=='postgresql':
                    require(db.execute('SELECT retention_prune(?,?,?)',(stream,seq,queue['receipt'])).fetchone()[0]==1,
                            'retention_conflict',status=409)
                else:
                    require(db.execute("DELETE FROM delivery_queue WHERE tenant=? AND stream=? AND seq=? AND state='done' AND receipt=?",
                                       (tenant,stream,seq,queue['receipt'])).rowcount==1,'retention_conflict',status=409)
                    if stream=='event':
                        require(db.execute('DELETE FROM events WHERE tenant=? AND seq=?',(tenant,seq)).rowcount==1,
                                'retention_conflict',status=409)
            self.store.audit(db,p,'retention.pruned',doc['id'],{'stream':stream,'rows':len(doc['records']),
                'archive_sha256':expected_sha,'checkpoint':point,'policy_version':policy['version'],'reason':reason})
            return {'id':doc['id'],'deleted':len(doc['records']),'duplicate':False,'archived':len(doc['records'])}
