"""Loopback-only HTTP transport for the explicitly selected lab profile."""
import hashlib
import json
import logging
import secrets
import socket
from collections import deque
import threading
import sys
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from . import __version__
from .core import Problem, Store, exact_fields, require, text_field, uid
from .operations import WorkerMonitor
from .transport import TokenBucket, HeaderBudget, interrupt_socket, reject_connection

log = logging.getLogger('bastion')
WEB = Path(__file__).with_name('web')


class Server(ThreadingHTTPServer):
    # No unbounded handler creation; non-daemon handlers finish a started transaction
    # before the application closes the underlying storage.
    daemon_threads = False
    request_queue_size = 32
    allow_reuse_address = not hasattr(socket, 'SO_EXCLUSIVEADDRUSE')

    def __init__(self, address, store, federation=None, *, max_connections=16,
                 request_deadline=30, requests_per_second=120, worker_max_age=60,
                 queue_max_age=300):
        require(address[0] == '127.0.0.1', message='Lab profile привязывается только к 127.0.0.1')
        require(type(max_connections) is int and 1 <= max_connections <= 128)
        require(type(request_deadline) in (int, float) and 0.1 <= request_deadline <= 120)
        require(type(requests_per_second) is int and 1 <= requests_per_second <= 1000)
        require(type(worker_max_age) in (int, float) and 0 < worker_max_age <= 3600)
        require(type(queue_max_age) in (int, float) and 0 < queue_max_age <= 86400)
        self.store = store
        self.federation = federation
        self.stop = threading.Event()
        self.login_attempts = deque()
        self.login_lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(max_connections)
        self.connection_lock = threading.Lock()
        self.connections = set()
        self.request_deadline = request_deadline
        self.admission = TokenBucket(requests_per_second, max(2, 2*requests_per_second))
        self.monitor = WorkerMonitor(worker_max_age)
        self.queue_max_age = queue_max_age
        self.worker = None
        super().__init__(address, Handler)
        self.worker = threading.Thread(target=self.work, daemon=True)
        self.worker.start()

    def server_bind(self):
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, address):
        if not self.admission.take():
            reject_connection(request, 429, 'connection_rate_limited', uid())
            self.shutdown_request(request)
            return
        with self.connection_lock:
            admitted = not self.stop.is_set() and self.slots.acquire(blocking=False)
            if admitted:
                self.connections.add(request)
        if not admitted:
            reject_connection(request, 503, 'server_busy', uid())
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.release_connection(request)
            raise

    def release_connection(self, request):
        with self.connection_lock:
            self.connections.discard(request)
            self.slots.release()

    def process_request_thread(self, request, address):
        timer = threading.Timer(self.request_deadline, interrupt_socket, args=(request,))
        timer.daemon = True
        try:
            timer.start()
            super().process_request_thread(request, address)
        finally:
            timer.cancel()
            self.shutdown_request(request)
            self.release_connection(request)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)

    def work(self):
        while not self.stop.is_set():
            try:
                self.store.expire_responses()
                self.store.process(stop=self.stop)
                self.monitor.success()
            except Exception:
                # A persistent fault must not flood the same disk that may be full.
                if self.monitor.failure():
                    log.error('Detection worker degraded; transaction rolled back')
            if self.stop.wait(0.5):
                break

    def readiness(self):
        storage, queue = 'unavailable', 'unknown'
        try:
            with self.store.connect() as db:
                # Probe an actual table, not a constant SELECT that can pass on a missing schema.
                stale = db.execute("SELECT 1 FROM events WHERE processed=0 AND work_state<>'dead' "
                                   "AND accepted_at<? LIMIT 1", (time.time()-self.queue_max_age,)).fetchone()
            storage, queue = 'ok', 'stale' if stale else 'ok'
        except Exception:
            pass  # Anonymous probe must never reveal SQL, paths, or tenant information.
        checks = {'storage': storage, 'queue': queue, 'disk': self.store.capacity.disk_state(),
                  'worker': 'stopped' if self.stop.is_set() or (self.worker is not None and not self.worker.is_alive())
                  else self.monitor.state()}
        ready = all(checks[k] == 'ok' for k in ('storage','queue','worker')) and checks['disk'] in ('ok','not_applicable')
        return {'status': 'ready' if ready else 'not_ready', 'checks': checks}

    def server_close(self):
        self.stop.set()
        with self.connection_lock:
            for request in self.connections:
                interrupt_socket(request)
        super().server_close()
        if self.worker is not None:
            self.worker.join()


class Handler(BaseHTTPRequestHandler):
    server_version = 'BastionGrid/'+__version__

    def log_message(self, *_):
        pass  # No tokens, payloads, or query strings in access logs.

    def setup(self):
        super().setup()
        self.connection.settimeout(min(10, self.server.request_deadline))

    def parse_request(self):
        original = self.rfile
        try:
            self.rfile = HeaderBudget(original)
            return super().parse_request()
        finally:
            self.rfile = original

    def reply(self, status, value, headers=None, content_type='application/json; charset=utf-8'):
        data = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
        try:
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; "
                             "img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('X-Request-ID', self.request_id)
            for k, v in (headers or {}).items():
                for entry in (v if isinstance(v,tuple) else (v,)):
                    self.send_header(k, entry)
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            self.close_connection = True

    def body(self):
        require(self.headers.get('Content-Type', '').split(';')[0] == 'application/json',
                'unsupported_media_type', 'Требуется application/json', 415)
        lengths = self.headers.get_all('Content-Length', [])
        require(not self.headers.get_all('Transfer-Encoding') and len(lengths) == 1, 'invalid_request',
                'Требуется один Content-Length без Transfer-Encoding')
        require(lengths[0].isascii() and lengths[0].isdecimal(), 'invalid_request')
        length = int(lengths[0])
        require(0 < length <= 1048576, 'payload_size', 'Лимит запроса — 1 МиБ', 413)
        raw = self.rfile.read(length)
        require(len(raw) == length, 'invalid_request')
        def unique_pairs(pairs):
            value = {}
            for key, item in pairs:
                require(key not in value, 'duplicate_key', 'Повтор ключа JSON')
                value[key] = item
            return value
        value = json.loads(raw, object_pairs_hook=unique_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))
        require(isinstance(value, dict))
        return value

    def lab_allowed(self,db,p,interactive=False):
        federation=self.server.federation
        if federation:
            require(p['tenant']==federation.tenant,'unauthorized','Недействительная учётная запись',401)
        configured=db.execute('SELECT 1 FROM federated_policy WHERE tenant=?',(p['tenant'],)).fetchone()
        # Even if the server is accidentally restarted without OIDC config, human lab
        # keys never become a fallback for a tenant with persisted federation.
        require((not interactive and p['role']=='collector') or not (configured or federation),
                'unauthorized','Для этого тенанта требуется OIDC',401)

    def principal(self):
        authorization = self.headers.get('Authorization', '')
        s=self.server.store
        federation=self.server.federation
        if authorization.startswith('Bearer '):
            require(not self.headers.get('Origin'), 'forbidden', 'Bearer разрешён только API-клиентам', 403)
            p=s.authenticate(authorization[7:])
            with s.connect() as db:
                self.lab_allowed(db,p)
            return p
        cookie = SimpleCookie()
        cookie.load(self.headers.get('Cookie', ''))
        require('bg_session' in cookie, 'unauthorized', 'Войдите в стенд', 401)
        token_hash = hashlib.sha256(cookie['bg_session'].value.encode()).hexdigest()
        # Validate and touch the session in the same write transaction.
        with s.tx() as db:
            session=db.execute('SELECT * FROM sessions WHERE token_hash=?',(token_hash,)).fetchone()
            require(session is not None,'unauthorized','Сеанс завершён',401)
            row=db.execute('SELECT * FROM identities WHERE token_hash=?',(session['identity_hash'],)).fetchone()
            require(row is not None,'unauthorized','Сеанс завершён',401)
            s.check_session(db,row,session)
            if row['auth_method']=='oidc':
                require(federation is not None and federation.tenant==row['tenant']
                        and session['policy_digest']==federation.digest,
                        'unauthorized','Сеанс завершён',401)
                federation.active(db)
            else:
                self.lab_allowed(db,row,True)
            if self.command != 'GET':
                require(secrets.compare_digest(self.headers.get('X-CSRF-Token', ''), session['csrf']),
                        'csrf_failed', 'Требуется CSRF token', 403)
            db.execute('UPDATE sessions SET last_seen=? WHERE id=?',(time.time(),session['id']))
            return dict(row)|{'csrf':session['csrf'],'session_id':session['id'],
                              'session_expires':session['expires'],'acr':session['acr'],
                              'auth_time':session['auth_time']}

    def version(self):
        v = self.headers.get('If-Match', '').strip('"')
        require(v.isdecimal(), 'precondition_required', 'Нужен If-Match с текущей версией', 428)
        return int(v)

    def rate_limit_login(self):
        with self.server.login_lock:
            now = time.monotonic()
            attempts = self.server.login_attempts
            while attempts and now-attempts[0] >= 60:
                attempts.popleft()
            require(len(attempts) < 20, 'rate_limited', 'Повторите вход через минуту', 429)
            attempts.append(now)
    def login(self, body):
        exact_fields(body, ['token'], ['token'])
        token=text_field(body,'token')
        self.rate_limit_login()
        p = self.server.store.authenticate(token)
        require(p['role'] != 'collector', 'forbidden', 'Collector не может открыть UI', 403)
        session, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.server.store.tx() as db:
            self.lab_allowed(db,p,True)
            self.server.store.live_principal(db, p)
            db.execute('DELETE FROM sessions WHERE expires<?', (time.time(),))
            db.execute('INSERT INTO sessions(token_hash,identity_hash,csrf,expires,id,created_at,last_seen) '
                       'VALUES(?,?,?,?,?,?,?)',
                       (hashlib.sha256(session.encode()).hexdigest(), p['token_hash'], csrf,
                        min(time.time()+900, p['expires']), uid(), time.time(), time.time()))
            self.server.store.audit(db, p, 'session.created', p['subject'])
        return {'subject': p['subject'], 'role': p['role'], 'tenant': p['tenant'], 'csrf': csrf,
                'policy': json.loads(p['policy']), 'version': p['version'], 'auth_method':'lab'}, {
            'Set-Cookie': f'bg_session={session}; HttpOnly; SameSite=Strict; Path=/; Max-Age=900'}

    def oidc_host(self):
        federation=self.server.federation
        require(federation is not None,'not_found','OIDC не настроен',404)
        require(self.headers.get('Host')==urlsplit(federation.redirect_uri).netloc,
                'invalid_host','Используйте точный loopback адрес OIDC',400)
        return federation

    def oidc_callback(self):
        federation=self.oidc_host()
        clear='bg_oidc_flow=; Path=/api/v1/oidc/callback; Max-Age=0; HttpOnly; SameSite=Lax'
        try:
            raw=urlsplit(self.path).query
            require(len(raw)<=8192,'invalid_request')
            query=parse_qs(raw,keep_blank_values=True,max_num_fields=8,strict_parsing=True)
            require(all(len(v)==1 for v in query.values()),'invalid_request')
            cookie=SimpleCookie()
            cookie.load(self.headers.get('Cookie',''))
            require('bg_oidc_flow' in cookie,'oidc_denied','Вход через OIDC не подтверждён',401)
            token,ttl=federation.complete({key:value[0] for key,value in query.items()},cookie['bg_oidc_flow'].value)
            return self.reply(303,b'',{'Location':'/','Set-Cookie':(
                f'bg_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}',clear)})
        except (Problem,ValueError,TypeError,KeyError):
            return self.reply(303,b'',{'Location':'/?oidc=failed','Set-Cookie':clear})
        except Exception:
            log.error('OIDC callback failed: %s',self.request_id)
            return self.reply(303,b'',{'Location':'/?oidc=failed','Set-Cookie':clear})

    def collection_query(self, numeric=False, default=500):
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        require(set(query) <= {'after', 'limit'} and all(len(v) == 1 for v in query.values()))
        after = query.get('after', ['0' if numeric else ''])[0]
        limit = int(query.get('limit', [str(default)])[0])
        return (int(after) if numeric else after, limit)

    def dispatch(self):
        self.request_id = uid()
        try:
            host = self.headers.get('Host', '')
            allowed = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
            require(host in allowed, 'invalid_host', 'Неверный Host', 400)
            origin = self.headers.get('Origin')
            if origin:
                require(origin == 'http://'+host, 'origin_denied', 'Запрос другого origin запрещён', 403)
            path = urlsplit(self.path).path
            if self.command == 'GET' and path in {'/', '/app.js', '/style.css', '/favicon.svg'}:
                filename = {'/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css', '/favicon.svg': 'favicon.svg'}[path]
                mime = {'/': 'text/html', '/app.js': 'text/javascript', '/style.css': 'text/css', '/favicon.svg': 'image/svg+xml'}[path]
                return self.reply(200, (WEB/filename).read_bytes(), content_type=mime+'; charset=utf-8')
            if self.command == 'GET' and path == '/healthz':
                return self.reply(200, {'status': 'ok', 'version': __version__, 'profile': 'local-lab',
                                        'storage': self.server.store.storage_profile})
            if self.command == 'GET' and path == '/readyz':
                readiness = self.server.readiness()
                return self.reply(200 if readiness['status'] == 'ready' else 503, readiness)
            if path=='/api/v1/oidc/config' and self.command=='GET':
                return self.reply(200,{'enabled':self.server.federation is not None})
            if path=='/api/v1/oidc/callback' and self.command=='GET':
                return self.oidc_callback()
            body = self.body() if self.command in {'POST', 'PATCH'} else {}
            if path=='/api/v1/oidc/start' and self.command=='POST':
                federation=self.oidc_host()
                exact_fields(body,['reauth'])
                reauth=body.get('reauth',False)
                require(type(reauth) is bool)
                self.rate_limit_login()
                url,browser=federation.start(reauth)
                return self.reply(200,{'authorization_url':url},{'Set-Cookie':
                    f'bg_oidc_flow={browser}; Path=/api/v1/oidc/callback; Max-Age=300; HttpOnly; SameSite=Lax'})
            if path == '/api/v1/session' and self.command == 'POST':
                result, headers = self.login(body)
                return self.reply(200, result, headers)
            p = self.principal()
            s = self.server.store
            if path == '/api/v1/session' and self.command == 'GET':
                return self.reply(200, {'subject': p['subject'], 'role': p['role'], 'tenant': p['tenant'],
                                        'csrf': p.get('csrf'), 'profile': 'oidc-lab' if p['auth_method']=='oidc' else 'local-lab',
                                        'auth_method':p['auth_method'], 'acr':p.get('acr'), 'auth_time':p.get('auth_time'),
                                        'policy': json.loads(p['policy']), 'version': p['version']})
            if path == '/api/v1/logout' and self.command == 'POST':
                require('csrf' in p, 'invalid_request')
                with s.tx() as db:
                    s.live_principal(db,p)
                    db.execute('DELETE FROM sessions WHERE csrf=? AND identity_hash=?', (p['csrf'], p['token_hash']))
                    s.audit(db, p, 'session.closed', p['subject'])
                return self.reply(200, {'logged_out': True}, {'Set-Cookie': 'bg_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'})
            collections = {'assets', 'rules', 'alerts', 'cases', 'responses', 'evidence', 'audit'}
            parts = path.strip('/').split('/')
            require(parts[:2] == ['api', 'v1'], 'not_found', 'Маршрут не найден', 404)
            tail = parts[2:]
            result = None
            if tail == ['overview'] and self.command == 'GET':
                result = s.overview(p)
            elif tail == ['telemetry', 'sources'] and self.command == 'GET':
                result = s.telemetry.sources(p, *self.collection_query())
            elif tail == ['telemetry', 'sources'] and self.command == 'POST':
                result = s.telemetry.create_source(p, body)
            elif len(tail) == 4 and tail[:2] == ['telemetry', 'sources'] and tail[3] == 'state' and self.command == 'POST':
                result = s.telemetry.source_state(p, tail[2], body, self.version())
            elif tail == ['telemetry', 'outbox'] and self.command == 'GET':
                from .outbox import Dispatcher
                s.authorize(p, 'audit')
                result = Dispatcher(s,p['tenant']).status(p)
            elif tail == ['telemetry', 'health'] and self.command == 'GET':
                result = s.telemetry.health(p)
            elif tail == ['telemetry', 'quotas'] and self.command == 'GET':
                result = s.telemetry.quotas(p)
            elif tail == ['telemetry', 'quotas'] and self.command == 'POST':
                result = s.telemetry.set_quotas(p, body, self.version())
            elif tail == ['telemetry', 'dead-letters'] and self.command == 'GET':
                query = parse_qs(urlsplit(self.path).query)
                require(set(query) <= {'after', 'limit'} and all(len(v)==1 for v in query.values()))
                result = s.telemetry.dead_letters(p, int(query.get('after', ['0'])[0]), int(query.get('limit', ['50'])[0]))
            elif len(tail) == 4 and tail[:2] == ['telemetry', 'dead-letters'] and tail[3] == 'retry' and self.command == 'POST':
                require(tail[2].isdecimal())
                result = s.telemetry.retry_dead(p, int(tail[2]), body, self.version())
            elif tail == ['identities'] and self.command == 'GET':
                result = s.access.list_identities(p, *self.collection_query())
            elif tail == ['identities'] and self.command == 'POST':
                result = s.access.issue(p, body)
            elif len(tail) == 3 and tail[0] == 'identities' and tail[2] in {'rotate', 'revoke', 'policy'} and self.command == 'POST':
                result = s.access.change(p, tail[1], tail[2], body, self.version())
            elif tail == ['sessions'] and self.command == 'GET':
                result = s.access.sessions(p, *self.collection_query())
            elif len(tail) == 3 and tail[0] == 'sessions' and tail[2] == 'revoke' and self.command == 'POST':
                exact_fields(body, [])
                result = s.access.end_session(p, tail[1])
            elif self.command == 'GET' and len(tail) == 1 and tail[0] in collections:
                result = s.collection(p, tail[0], *self.collection_query(tail[0] == 'audit'))
            elif self.command == 'GET' and tail == ['evidence', 'export']:
                result = s.export(p)
            elif self.command == 'POST' and tail == ['assets']:
                result = s.create_asset(p, body)
            elif self.command == 'POST' and tail == ['rules']:
                result = s.rule(p, body)
            elif self.command == 'POST' and len(tail) == 3 and tail[0] == 'rules' and tail[2] == 'publish':
                result = s.publish(p, tail[1], self.version())
            elif self.command == 'POST' and len(tail) == 3 and tail[0] == 'rules' and tail[2] == 'replay':
                result = s.replay(p, tail[1])
            elif self.command == 'POST' and len(tail) == 3 and tail[0] == 'rules' and tail[2] == 'test':
                result = s.test_rule(p, tail[1], body)
            elif self.command == 'POST' and len(tail) == 3 and tail[0] == 'responses' and tail[2] in ('reject', 'cancel'):
                result = s.finish_response(p, tail[1], tail[2], body, self.version())
            elif tail == ['posture', 'findings'] and self.command == 'GET':
                result = s.posture.list(p, *self.collection_query())
            elif tail == ['posture', 'imports'] and self.command == 'POST':
                result = s.posture.ingest(p, body)
            elif len(tail)==2 and tail[0]=='posture' and tail[1] in ('cmdb','feeds','scans'):
                sbom=s.posture.sbom
                if self.command=='POST':
                    handler={'cmdb':sbom.register_mapping,'feeds':sbom.register_feed,'scans':sbom.import_scan}[tail[1]]
                    result=handler(p,body)
                elif self.command=='GET':
                    result=sbom.list_records(p,tail[1],*self.collection_query(default=50))
                else:
                    raise Problem(404,'not_found','Маршрут не найден')
            elif len(tail)==3 and tail[0]=='posture' and tail[1] in ('cmdb','feeds','scans') and self.command=='GET':
                result=s.posture.sbom.record(p,tail[1],tail[2])
            elif len(tail) == 4 and tail[:2] == ['posture', 'findings'] and tail[3] == 'workflow' and self.command == 'POST':
                result = s.posture.update(p, tail[2], body, self.version())
            elif self.command == 'POST' and tail == ['events', 'ingest']:
                result = s.ingest(p, body)
            elif self.command == 'POST' and tail == ['events', 'search']:
                result = s.search(p, body)
            elif self.command == 'POST' and tail == ['cases']:
                result = s.create_case(p, body, self.headers.get('Idempotency-Key', ''))
            elif self.command == 'PATCH' and len(tail) == 3 and tail[0] == 'cases' and tail[2] == 'status':
                result = s.transition(p, tail[1], body, self.version())
            elif self.command == 'POST' and tail == ['responses']:
                result = s.response(p, body)
            elif self.command == 'POST' and len(tail) == 3 and tail[0] == 'responses' and tail[2] == 'approvals':
                result = s.approve(p, tail[1], self.version())
            elif self.command == 'POST' and tail == ['evidence']:
                result = s.evidence(p, body)
            else:
                raise Problem(404, 'not_found', 'Маршрут не найден')
            headers = {'ETag': f'"{result["version"]}"'} if 'version' in result else {}
            self.reply(200, result, headers)
        except Problem as e:
            headers = {'Retry-After': '60'} if e.status in (429, 503) else {}
            self.reply(e.status, {'error_code': e.code, 'message': e.message, 'request_id': self.request_id,
                                  'trace_id': self.request_id, 'version': __version__}, headers)
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except (ValueError, TypeError, KeyError, RecursionError):
            self.reply(400, {'error_code': 'invalid_request', 'message': 'Неверный формат запроса',
                             'request_id': self.request_id, 'trace_id': self.request_id, 'version': __version__})
        except Exception:
            log.exception('Request failed: %s', self.request_id)
            self.reply(503, {'error_code': 'service_unavailable', 'message': 'Операция не завершена',
                             'request_id': self.request_id, 'trace_id': self.request_id, 'version': __version__})

    do_GET = dispatch
    do_POST = dispatch
    do_PATCH = dispatch
