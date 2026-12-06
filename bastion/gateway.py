"""Separate loopback-only HTTPS ingress. TLS validates the peer before application enrollment."""
import hashlib
import json
import ssl
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .core import Problem, require, uid
from .event_schema import registry
from .gateway_access import Enrollment


def server_context(certificate, key, ca):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate, key)
    context.load_verify_locations(cafile=ca)
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, address, store, tenant, context):
        if address[0] != '127.0.0.1' or context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError('Gateway requires loopback and mandatory client certificate')
        self.store = store
        self.enrollment = Enrollment(store, tenant)
        self.context = context
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            request.settimeout(5)
            with self.context.wrap_socket(request, server_side=True) as secured:
                self.finish_request(secured, address)
        except (OSError, ssl.SSLError):
            pass  # Handshake failures and disconnects never log certificates or bodies.
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def handle_error(self, *_):
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    server_version = 'BastionGateway'

    def log_message(self, *_):
        pass

    def body(self):
        require(self.headers.get('Content-Type', '').split(';')[0] == 'application/json',
                'unsupported_media_type', 'Требуется application/json', 415)
        require(not self.headers.get('Transfer-Encoding') and len(self.headers.get_all('Content-Length', [])) == 1,
                'invalid_request', 'Требуется один Content-Length')
        length = int(self.headers['Content-Length'])
        require(0 < length <= 1048576, 'payload_size', 'Лимит запроса — 1 МиБ', 413)
        data = self.rfile.read(length)
        require(len(data) == length)
        def pairs(items):
            obj = {}
            for k, v in items:
                require(k not in obj, 'duplicate_key', 'Повтор ключа JSON')
                obj[k] = v
            return obj
        return json.loads(data.decode('utf-8'), object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))

    def reply(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Connection', 'close')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            if status == 429:
                self.send_header('Retry-After', '60')
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def dispatch(self, method):
        try:
            # Consume the bounded POST before authorization; otherwise a TCP close
            # with unread body may reset the connection and lose the 401/403 reply.
            body = self.body() if method == 'POST' else None
            require(not (self.headers.get('Authorization') or self.headers.get('Cookie') or self.headers.get('Origin')),
                    'invalid_request', 'Только сертификат клиента', 400)
            fingerprint = hashlib.sha256(self.connection.getpeercert(binary_form=True)).hexdigest()
            enrollment = self.server.enrollment
            if method == 'POST' and self.path == '/api/v1/gateway/enroll':
                result = enrollment.enroll(fingerprint, body)
            else:
                p = enrollment.principal(fingerprint)
                if method == 'POST' and self.path == '/api/v1/events/ingest':
                    result = self.server.store.ingest(p, body)
                elif method == 'GET' and self.path == '/api/v1/gateway/schemas':
                    result = registry()
                else:
                    raise Problem(404, 'not_found', 'Маршрут не найден')
            self.reply(200, result)
        except Problem as e:
            self.reply(e.status, {'error_code': e.code, 'message': e.message, 'request_id': uid()})
        except (ValueError, UnicodeError, RecursionError, OverflowError):
            self.reply(400, {'error_code': 'invalid_request', 'message': 'Некорректное тело запроса', 'request_id': uid()})
        except sqlite3.Error:
            self.reply(503, {'error_code': 'storage_unavailable', 'message': 'Хранилище недоступно', 'request_id': uid()})
        except Exception:
            self.reply(500, {'error_code':'internal_error','message':'Внутренняя ошибка шлюза','request_id':uid()})

    def do_POST(self):
        self.dispatch('POST')

    def do_GET(self):
        self.dispatch('GET')
