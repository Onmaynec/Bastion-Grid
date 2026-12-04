"""Local encrypted spool primitives; no network or remote commands."""
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
from contextlib import contextmanager


class SpoolError(ValueError):
    pass


def binding(config):
    from .core import canonical
    return hashlib.sha256(canonical({k:config[k] for k in ('url','source_id','asset_id')}).encode()).hexdigest()


def private_key_file(path):
    """Create a 256-bit key, never overwrite or print it."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(base64.b64encode(os.urandom(32))+b'\n')
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(path.parent)


class SpoolCipher:
    def __init__(self, path, owner):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise SpoolError('Для schema 2 установите requirements-oidc.txt') from None
        path = Path(path)
        if os.name != 'nt' and path.stat().st_mode & 0o077:
            raise SpoolError('Spool key должен быть доступен только владельцу (0600)')
        try:
            with path.open('rb') as stream:
                raw = stream.read(256).strip()
            key = base64.b64decode(raw,validate=True)
            if len(key)!=32 or base64.b64encode(key)!=raw:
                raise ValueError('invalid key')
        except (ValueError,binascii.Error):
            raise SpoolError('Некорректный spool key') from None
        self.aead = AESGCM(key)
        self.owner = owner

    def aad(self, context):
        return ('bastion-spool-v2:'+self.owner+':'+str(context)).encode('ascii')

    def seal(self, data, context):
        nonce=os.urandom(12)
        return nonce+self.aead.encrypt(nonce,data,self.aad(context))

    def open(self, data, context):
        from cryptography.exceptions import InvalidTag
        if not isinstance(data,bytes) or len(data)<28:
            raise SpoolError('Повреждённый spool payload')
        try:
            return self.aead.decrypt(data[:12],data[12:],self.aad(context))
        except (InvalidTag,ValueError):
            raise SpoolError('Неверный ключ или нарушена целостность spool') from None

    def key_check(self):
        return base64.b64encode(self.seal(b'Bastion Grid spool key v2','key-check')).decode('ascii')

    def verify_check(self, value):
        try:
            valid=self.open(base64.b64decode(value,validate=True),'key-check')==b'Bastion Grid spool key v2'
        except (ValueError,TypeError,binascii.Error):
            raise SpoolError('Неверный ключ или нарушена целостность spool') from None
        if not valid:
            raise SpoolError('Неверный spool key')


def decode_event(body, size, seq, config, cipher=None):
    from .core import canonical
    try:
        raw = cipher.open(body,seq) if cipher else body.encode('utf-8')
        event = json.loads(raw)
        if len(raw)!=size or not isinstance(event,dict) or canonical(event).encode()!=raw:
            raise ValueError('noncanonical event')
        if event.get('source_id')!=config['source_id'] or event.get('asset_id')!=config['asset_id']:
            raise ValueError('wrong binding')
        return event
    except (ValueError,AttributeError,TypeError,UnicodeError,RecursionError):
        raise SpoolError('Spool: проверка payload не пройдена; запись сохранена') from None


@contextmanager
def process_lock(spool):
    """Exclusive cooperating-process lock, released by the OS on exit/crash.

    The lock file is deliberately never removed (would permit inode races).
    """
    path=Path(str(spool)+'.lock')
    path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path,os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
    locked=False
    try:
        if os.name=='nt':
            import msvcrt
            if os.fstat(fd).st_size==0:
                os.write(fd,b'\0')
            os.lseek(fd,0,os.SEEK_SET)
            msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        locked=True
        yield
    except OSError:
        if not locked:
            raise SpoolError('Spool занят другим процессом') from None
        raise
    finally:
        if locked:
            if os.name=='nt':
                os.lseek(fd,0,os.SEEK_SET)
                msvcrt.locking(fd,msvcrt.LK_UNLCK,1)
            else:
                fcntl.flock(fd,fcntl.LOCK_UN)
        os.close(fd)


def sync_directory(path):
    if os.name!='nt':
        fd=os.open(path,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def atomic_json(path,value):
    path=Path(path)
    fd,name=tempfile.mkstemp(prefix=path.name+'.',suffix='.tmp',dir=path.parent)
    try:
        with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as f:
            json.dump(value,f,ensure_ascii=False,sort_keys=True)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(10):
            try:
                os.replace(name,path)
                break
            except PermissionError:
                if os.name!='nt' or attempt==9:
                    raise
                time.sleep(.05)
        sync_directory(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def migrate_spool(config):
    """Copy legacy rows into a new encrypted SQLite file; atomic replacement.

    Caller must hold process_lock and stop all old-version processes.
    No plaintext is written into the new database, even its rollback journal.
    """
    from .collector import Collector
    path=Path(config['spool'])
    if not config.get('spool_key_file') or not path.is_file():
        raise SpoolError('Требуется существующий schema 1 spool и spool_key_file')
    cipher=SpoolCipher(config['spool_key_file'],binding(config))
    fd,name=tempfile.mkstemp(prefix=path.name+'.encrypted-',suffix='.sqlite3',dir=path.parent)
    os.close(fd)
    temporary=Path(name)
    source=None
    try:
        source=sqlite3.connect(path.resolve().as_uri()+'?mode=rw',uri=True,timeout=1)
        source.row_factory=sqlite3.Row
        source.execute('BEGIN EXCLUSIVE')
        if source.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise SpoolError('Spool: нарушена целостность SQLite')
        meta=dict(source.execute('SELECT key,value FROM metadata'))
        if meta.get('binding')!=binding(config) or meta.get('schema')!='1':
            raise SpoolError('Требуется исходный schema 1 с прежней привязкой')
        if source.execute('PRAGMA journal_mode').fetchone()[0].lower()!='delete':
            raise SpoolError('Остановите старый collector; требуется journal_mode=DELETE')
        target=Collector(config|{'spool':str(temporary)})
        count=0
        with target.db() as db:
            for row in source.execute('SELECT * FROM queue ORDER BY seq'):
                decode_event(row['body'],row['size'],row['seq'],config)
                encrypted=cipher.seal(row['body'].encode('utf-8'),row['seq'])
                db.execute('INSERT INTO queue(seq,body,size,attempts,next_attempt,blocked,code) VALUES(?,?,?,?,?,?,?)',
                           (row['seq'],encrypted,row['size'],row['attempts'],row['next_attempt'],row['blocked'],row['code']))
                count+=1
            for row in source.execute('SELECT name,value FROM counters'):
                db.execute('INSERT INTO counters VALUES(?,?)',tuple(row))
            old_seq=source.execute("SELECT seq FROM sqlite_sequence WHERE name='queue'").fetchone()
            if old_seq:
                db.execute("DELETE FROM sqlite_sequence WHERE name='queue'")
                db.execute("INSERT INTO sqlite_sequence(name,seq) VALUES('queue',?)",(old_seq[0],))
        if target.verify_spool()['verified']!=count:
            raise SpoolError('Не совпало количество записей')
        source.rollback()
        source.close()
        source=None
        with temporary.open('r+b') as stream:
            os.fsync(stream.fileno())
        os.replace(temporary,path)
        sync_directory(path.parent)
        return {'schema':2,'migrated_events':count}
    finally:
        if source is not None:
            source.close()
        temporary.unlink(missing_ok=True)
