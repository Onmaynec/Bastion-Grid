"""Visible foreground collector for the loopback lab; no remote execution or persistence."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import ssl
import time
import sys
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler, HTTPSHandler

from . import __version__
from .core import canonical, utc
from .collector_spool import SpoolCipher, SpoolError, binding, decode_event, process_lock, private_key_file, migrate_spool


SUPPORTED_SPOOL_SCHEMAS = (1, 2)


class CollectorError(ValueError):
    pass


def config_file(path):
    value = json.loads(Path(path).read_text(encoding='utf-8'))
    common = {'url', 'source_id', 'asset_id', 'spool'}
    lab = common | {'token_file'}
    mtls = common | {'certificate', 'key', 'ca'}
    if not isinstance(value, dict) or set(value)-{'spool_key_file'} not in (lab, mtls):
        raise CollectorError('Конфигурация: url, source_id, asset_id, spool; token_file либо certificate/key/ca')
    tls = set(value)-{'spool_key_file'} == mtls
    if any(not isinstance(v, str) or not v.strip() for v in value.values()):
        raise CollectorError('Поля конфигурации должны быть непустыми строками')
    parsed = urlsplit(value['url'])
    if (parsed.scheme != ('https' if tls else 'http') or parsed.hostname != '127.0.0.1' or parsed.username or parsed.password
            or parsed.path not in ('', '/') or parsed.query or parsed.fragment):
        raise CollectorError('Разрешён только loopback 127.0.0.1 без пути и credentials; HTTPS для mTLS')
    try:
        parsed.port
    except ValueError:
        raise CollectorError('Некорректный порт') from None
    value['url'] = value['url'].rstrip('/')
    for name in ('source_id', 'asset_id'):
        if value[name] != value[name].strip() or len(value[name]) > 200:
            raise CollectorError('Некорректный идентификатор источника или актива')
    file_fields = ('certificate','key','ca','spool') if tls else ('token_file','spool')
    if 'spool_key_file' in value:
        file_fields += ('spool_key_file',)
    for name in file_fields:
        value[name] = str((Path(path).resolve().parent / value[name]).resolve())
    reserved={os.path.normcase(str(Path(value['spool']+suffix).resolve()))
              for suffix in ('.lock','.runtime.json','-journal','-wal','-shm')}
    if reserved.intersection(os.path.normcase(value[k]) for k in file_fields):
        raise CollectorError('Путь credentials пересекается со служебными файлами spool')
    if len({os.path.normcase(value[k]) for k in file_fields})!=len(file_fields):
        raise CollectorError('Spool, credentials и spool key должны быть отдельными файлами')
    for name in file_fields:
        if Path(value[name]).exists() and any(Path(value[other]).exists() and os.path.samefile(value[name],value[other])
                                            for other in file_fields if other!=name):
            raise CollectorError('Файлы конфигурации указывают на один объект')
    return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def tls_opener(config):
    context=ssl.create_default_context(cafile=config['ca'])
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(config['certificate'],config['key'])
    return build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))


def enroll(config, code_file):
    if 'certificate' not in config:
        raise CollectorError('Enrollment требует mTLS config')
    code = Path(code_file).read_text(encoding='utf-8').strip()
    if not code or len(code)>128 or not code.isascii():
        raise CollectorError('Некорректный enrollment code')
    request = Request(config['url']+'/api/v1/gateway/enroll',data=canonical({'code':code}).encode(),
                      method='POST',headers={'Content-Type':'application/json'})
    try:
        with tls_opener(config).open(request,timeout=10) as response:
            result = json.loads(response.read(65537))
            if response.status != 200 or result.get('enrolled') is not True:
                raise CollectorError('Enrollment не подтверждён')
            return result
    except (HTTPError, URLError, OSError, ValueError, ssl.SSLError):
        raise CollectorError('Enrollment не подтверждён') from None


def transport(config, event):
    # Read on every attempt: rotation replaces credential files, never event IDs.
    try:
        headers = {'Content-Type':'application/json'}
        if 'certificate' in config:
            opener = tls_opener(config)
        else:
            token = Path(config['token_file']).read_text(encoding='utf-8').strip()
            if not token or len(token) > 4096 or any(c.isspace() for c in token):
                raise CollectorError('Некорректный файл ключа collector')
            headers['Authorization'] = 'Bearer '+token
            opener = build_opener(ProxyHandler({}), NoRedirect())
        request = Request(config['url']+'/api/v1/events/ingest',
                          data=canonical({'events': [event]}).encode(), method='POST', headers=headers)
        with opener.open(request, timeout=10) as response:
            raw = response.read(65537)
            if len(raw) > 65536:
                return 502, {}, None
            try:
                body = json.loads(raw)
            except (ValueError, UnicodeError):
                return 502, {}, None
            return response.status, body, None
    except HTTPError as e:
        retry = e.headers.get('Retry-After', '')
        e.close()
        return e.code, {}, int(retry) if retry.isascii() and retry.isdigit() and len(retry)<=10 else None
    except (URLError, TimeoutError, OSError, ValueError):
        return 503, {}, None


class Collector:
    def __init__(self, config, max_events=1000, max_bytes=4194304):
        if type(max_events) is not int or not 1 <= max_events <= 100000:
            raise CollectorError('max-events: 1–100000')
        if type(max_bytes) is not int or not 1024 <= max_bytes <= 1073741824:
            raise CollectorError('max-bytes: 1024–1073741824')
        self.config, self.max_events, self.max_bytes = config, max_events, max_bytes
        self.path = Path(config['spool'])
        self.path.parent.mkdir(parents=True, exist_ok=True)
        owner=binding(config)
        self.cipher=SpoolCipher(config['spool_key_file'],owner) if config.get('spool_key_file') else None
        self.schema=2 if self.cipher else 1
        with self.db() as db:
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables and not {'metadata','queue','counters'} <= tables:
                raise CollectorError('Это не база collector spool')
            db.execute('CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)')
            old = db.execute("SELECT value FROM metadata WHERE key='binding'").fetchone()
            if old and old[0] != owner:
                raise CollectorError('Очередь принадлежит другому endpoint/source/asset; используйте другой spool')
            schema = db.execute("SELECT value FROM metadata WHERE key='schema'").fetchone()
            if tables and (not old or not schema):
                raise CollectorError('Отсутствуют metadata spool')
            if schema and schema[0] != str(self.schema):
                raise CollectorError('Несовместимая схема очереди или конфигурация ключа; требуется явная миграция')
            db.execute("INSERT OR IGNORE INTO metadata VALUES('binding',?)", (owner,))
            db.execute("INSERT OR IGNORE INTO metadata VALUES('schema',?)",(str(self.schema),))
            if self.cipher:
                check=db.execute("SELECT value FROM metadata WHERE key='key_check'").fetchone()
                if schema:
                    if not check:
                        raise CollectorError('Отсутствует контрольная запись spool key')
                    self.cipher.verify_check(check[0])
                else:
                    db.execute("INSERT INTO metadata VALUES('key_check',?)",(self.cipher.key_check(),))
            db.execute('CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY AUTOINCREMENT, '
                       'body TEXT NOT NULL, size INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, '
                       'next_attempt REAL NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0, code INTEGER)')
            db.execute('CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,value INTEGER NOT NULL)')
        self.path.chmod(0o600)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def count(db, name):
        db.execute('INSERT INTO counters VALUES(?,1) ON CONFLICT(name) DO UPDATE SET value=value+1', (name,))

    def sample(self):
        # Deliberately excludes usernames, process arguments, files, addresses and machine identifiers.
        event = {'event_id': str(uuid.uuid4()), 'source_id': self.config['source_id'],
                 'asset_id': self.config['asset_id'], 'event_time': utc(), 'schema_version': 1,
                 'attributes': {'event_type': 'endpoint_heartbeat', 'collector_version': __version__,
                                'os_family': platform.system(), 'os_release': platform.release()[:200],
                                'architecture': platform.machine()[:200], 'python_version': platform.python_version(),
                                'profile': 'local-lab'}}
        body = canonical(event)
        size = len(body.encode('utf-8'))
        with self.db() as db:
            usage = db.execute('SELECT COUNT(*),COALESCE(SUM(size),0) FROM queue').fetchone()
            if usage[0] >= self.max_events or usage[1]+size > self.max_bytes:
                self.count(db, 'dropped')
                return False
            if self.cipher:
                cur=db.execute('INSERT INTO queue(body,size) VALUES(?,?)',(b'',size))
                db.execute('UPDATE queue SET body=? WHERE seq=?',
                           (self.cipher.seal(body.encode('utf-8'),cur.lastrowid),cur.lastrowid))
            else:
                db.execute('INSERT INTO queue(body,size) VALUES(?,?)', (body, size))
            self.count(db, 'sampled')
        return True

    def status(self):
        with self.db() as db:
            row = db.execute('SELECT COUNT(*) AS queued,COALESCE(SUM(size),0) AS payload_bytes, '
                             'COALESCE(SUM(blocked),0) AS blocked,MIN(next_attempt) AS next_attempt FROM queue').fetchone()
            head = db.execute('SELECT attempts,code,blocked FROM queue ORDER BY seq LIMIT 1').fetchone()
            return dict(row) | {'head': dict(head) if head else None, 'counters': {r['name']: r['value'] for r in db.execute('SELECT * FROM counters')},
                                'max_events': self.max_events, 'max_bytes': self.max_bytes,
                                'profile': 'local-lab', 'encrypted': bool(self.cipher), 'spool_schema': self.schema}

    def verify_spool(self):
        with self.db() as db:
            if db.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                raise SpoolError('SQLite integrity check failed')
            verified=0
            for row in db.execute('SELECT seq,body,size FROM queue ORDER BY seq'):
                decode_event(row['body'],row['size'],row['seq'],self.config,self.cipher)
                verified+=1
            return {'verified':verified,'encrypted':bool(self.cipher),'spool_schema':self.schema}

    def retry_blocked(self):
        with self.db() as db:
            n = db.execute('UPDATE queue SET blocked=0,next_attempt=0 WHERE blocked=1').rowcount
            if n:
                self.count(db, 'manual_retries')
            return n

    def flush(self, limit=100, send=transport, stop=None):
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise CollectorError('limit: 1–1000')
        delivered = 0
        for _ in range(limit):
            if stop is not None and stop.is_set():
                break
            # One local writer owns the send/ack decision, including concurrent CLI instances.
            # Network timeout is bounded; a crash after remote commit keeps the original event ID.
            with self.db() as db:
                row = db.execute('SELECT * FROM queue WHERE blocked=0 ORDER BY seq LIMIT 1').fetchone()
                if not row or row['next_attempt'] > time.time():
                    break
                status, body, retry = send(self.config, decode_event(row['body'],row['size'],row['seq'],self.config,self.cipher))
                accepted, duplicates = (body.get('accepted'), body.get('duplicates')) if isinstance(body, dict) else (None, None)
                valid_ack = (status == 200 and isinstance(body, dict) and body.get('durable') is True
                             and isinstance(accepted, list) and isinstance(duplicates, list)
                             and len(accepted)+len(duplicates) == 1
                             and all(type(n) is int and n > 0 for n in accepted+duplicates))
                if valid_ack:
                    db.execute('DELETE FROM queue WHERE seq=?', (row['seq'],))
                    self.count(db, 'duplicates' if duplicates else 'accepted')
                    delivered += 1
                    continue
                permanent = 300 <= status < 500 and status not in (408, 429)
                delay = min(300, 2**min(row['attempts'], 8))
                if status == 429 and type(retry) is int:
                    delay = max(delay, min(86400, max(1, retry)))
                db.execute('UPDATE queue SET attempts=attempts+1,next_attempt=?,blocked=?,code=? WHERE seq=?',
                           (time.time()+delay, int(permanent), status, row['seq']))
                self.count(db, 'blocked_attempts' if permanent else 'retry_attempts')
                if not permanent:
                    break
        return delivered


def main():
    parser = argparse.ArgumentParser(description='BASTION GRID: локальный collector')
    parser.add_argument('--config', required=True)
    parser.add_argument('--max-events', type=int, default=1000)
    parser.add_argument('--max-bytes', type=int, default=4194304)
    parser.add_argument('command', choices=['sample','flush','status','run','retry-blocked','enroll',
                                           'keygen','migrate-spool','verify-spool','doctor'])
    parser.add_argument('--interval', type=int, default=60)
    parser.add_argument('--code-file', help='Одноразовый enrollment code в отдельном файле')
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if not 5 <= args.interval <= 3600:
            raise CollectorError('interval: 5–3600 секунд')
        config = config_file(args.config)
        if args.command == 'enroll':
            if not args.code_file:
                raise CollectorError('Укажите --code-file')
            print(json.dumps(enroll(config,args.code_file),ensure_ascii=False))
            return 0
        if args.command == 'doctor':
            from .collector_runtime import doctor
            result=doctor(config)
            print(json.dumps(result,ensure_ascii=False,indent=2))
            return 0 if result['ok'] else 1
        if args.command == 'run':
            from .collector_runtime import foreground
            return foreground(config,args.interval,args.max_events,args.max_bytes)
        with process_lock(config['spool']):
            if args.command == 'keygen':
                if not config.get('spool_key_file'):
                    raise CollectorError('Настройте spool_key_file')
                private_key_file(config['spool_key_file'])
                result={'key_created':True}
            elif args.command == 'migrate-spool':
                result=migrate_spool(config)
            else:
                collector=Collector(config,args.max_events,args.max_bytes)
                if args.command=='verify-spool':
                    result=collector.verify_spool()
                else:
                    if args.command == 'sample' and not collector.sample():
                        print('Очередь заполнена; новое наблюдение не сохранено.')
                        return 2
                    if args.command=='flush':
                        collector.flush()
                    elif args.command=='retry-blocked':
                        collector.retry_blocked()
                    result=collector.status()
            print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except KeyboardInterrupt:
        print('Collector остановлен; очередь сохранена.')
        return 0
    except (ValueError,OSError,sqlite3.Error):
        print('Ошибка collector: проверьте конфигурацию, ключ, блокировку и целостность очереди.')
        return 1


if __name__ == '__main__':
    for stream in (sys.stdout,sys.stderr):
        if stream is not None:
            stream.reconfigure(encoding='utf-8',errors='backslashreplace')
    raise SystemExit(main())
