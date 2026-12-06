"""Finite admission and absolute socket lifetime for the loopback HTTP listener."""
import http.client
import json
import socket
import threading
import time

from . import __version__


class TokenBucket:
    def __init__(self, rate, burst, clock=time.monotonic):
        self.rate = rate
        self.burst = burst
        self.clock = clock
        self.tokens = float(burst)
        self.updated = clock()
        self.lock = threading.Lock()

    def take(self):
        with self.lock:
            now = self.clock()
            self.tokens = min(self.burst, self.tokens + max(0, now-self.updated)*self.rate)
            self.updated = now
            if self.tokens < 1:
                return False
            self.tokens -= 1
            return True


class HeaderBudget:
    """Bound aggregate header bytes before http.client constructs the header list."""
    def __init__(self, file, limit=32768):
        self.file, self.remaining = file, limit

    def readline(self, size=-1):
        maximum = self.remaining+1 if size < 0 else min(size, self.remaining+1)
        line = self.file.readline(maximum)
        self.remaining -= len(line)
        if self.remaining < 0:
            raise http.client.LineTooLong('aggregate header budget')
        return line


def interrupt_socket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def reject_connection(sock, status, code, request_id):
    """Best-effort short response without blocking the accept loop or spawning a thread."""
    reason = 'Too Many Requests' if status == 429 else 'Service Unavailable'
    body = json.dumps({'error_code': code, 'message': 'Лимит сетевого приёма',
                       'request_id': request_id, 'trace_id': request_id, 'version': __version__},
                      ensure_ascii=False).encode()
    header = (f'HTTP/1.0 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\n'
              f'Content-Length: {len(body)}\r\nConnection: close\r\nCache-Control: no-store\r\n'
              'X-Content-Type-Options: nosniff\r\nRetry-After: 1\r\n\r\n').encode('ascii')
    try:
        sock.setblocking(False)
        sock.sendall(header+body)
    except OSError:
        # Unread client data, disconnect, full send buffer: close without more work.
        pass
