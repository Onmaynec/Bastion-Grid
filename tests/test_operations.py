"""Operational guardrails: bounded loopback transport, readiness, and storage pressure."""
import http.client
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from bastion.core import Store, Problem
from bastion.operations import WorkerMonitor
from bastion.server import Server
from bastion.transport import TokenBucket


def eventually(predicate, timeout=5):
    end = time.monotonic()+timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError('Condition not reached before timeout')


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name)/'db.sqlite3', max_stored_events=3)
        self.token = self.store.identity('a','admin','admin')
        self.p = self.store.authenticate(self.token)
        self.asset = self.store.create_asset(self.p, {'hostname':'one','os':'Linux'})

    def event(self, i, asset=None):
        return {'event_id':str(i),'source_id':'source','asset_id':(asset or self.asset)['id'],
                'event_time':'2026-11-28T00:00:00Z','schema_version':1,'attributes':{'event_type':'heartbeat'}}

    def listen(self, **kwargs):
        server = Server(('127.0.0.1',0), self.store, **kwargs)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def request(self, server, path, method='GET', raw=None, headers=None):
        with_connection = http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        try:
            with_connection.request(method,path,body=raw,headers=headers or {})
            response=with_connection.getresponse()
            return response.status,dict(response.getheaders()),response.read()
        finally:
            with_connection.close()

    def socket_to(self, server):
        client=socket.create_connection(('127.0.0.1',server.server_port),timeout=3)
        self.addCleanup(client.close)
        return client

    @staticmethod
    def receive(client):
        result=b''
        try:
            while chunk:=client.recv(4096):
                result+=chunk
        except ConnectionResetError:
            pass
        return result

    def count_active(self, server):
        with server.connection_lock:
            return len(server.connections)

    def test_idle_heartbeat_and_worker_failure_recovery(self):
        server=self.listen()
        eventually(lambda: server.monitor.state()=='ok')
        self.assertEqual(self.request(server,'/healthz')[0],200)
        status,_,raw=self.request(server,'/readyz')
        self.assertEqual(status,200)
        self.assertEqual(json.loads(raw)['checks'], {'storage':'ok','queue':'ok','disk':'ok','worker':'ok'})
        with patch.object(self.store,'process',side_effect=sqlite3.OperationalError('private database location')):
            eventually(lambda: server.monitor.state()=='error')
            code,_,raw=self.request(server,'/readyz')
            self.assertEqual(code,503)
            self.assertEqual(json.loads(raw)['checks']['worker'],'error')
            self.assertNotIn(b'private database location',raw)
            self.assertEqual(self.request(server,'/healthz')[0],200)
        eventually(lambda: server.monitor.state()=='ok')
        self.assertEqual(self.request(server,'/readyz')[0],200)

    def test_worker_stale_and_starting(self):
        with patch('bastion.operations.time.monotonic',return_value=10) as clock:
            monitor=WorkerMonitor(max_age=5)
            self.assertEqual(monitor.state(),'starting')
            monitor.success()
            self.assertEqual(monitor.state(),'ok')
            clock.return_value=16
            self.assertEqual(monitor.state(),'stalled')
            self.assertTrue(monitor.failure())
            self.assertFalse(monitor.failure())
            self.assertEqual(monitor.state(),'error')
            monitor.success()
            self.assertEqual(monitor.state(),'ok')

    def test_readiness_storage_queue_and_disk_degradation(self):
        with patch.object(self.store,'process',return_value=0):
            server=self.listen(queue_max_age=10)
            eventually(lambda:server.monitor.state()=='ok')
            self.store.ingest(self.p,{'events':[self.event(1)]})
            with self.store.tx() as db:
                db.execute('UPDATE events SET accepted_at=?',(time.time()-30,))
            code,_,data=self.request(server,'/readyz')
            self.assertEqual(code,503)
            self.assertEqual(json.loads(data)['checks']['queue'],'stale')
            with patch.object(self.store,'connect',side_effect=sqlite3.OperationalError('secret')):
                code,_,data=self.request(server,'/readyz')
                self.assertEqual(code,503)
                self.assertEqual(json.loads(data)['checks']['storage'],'unavailable')
                self.assertEqual(json.loads(data)['checks']['queue'],'unknown')
                self.assertNotIn(b'secret',data)
            with patch.object(self.store.capacity,'disk_state',return_value='low'):
                code,_,data=self.request(server,'/readyz')
                self.assertEqual(code,503)
                self.assertEqual(json.loads(data)['checks']['disk'],'low')
            self.assertEqual(self.request(server,'/readyz',headers={'Host':'evil.example'})[0],400)

    def test_connection_limit_releases_slot_and_backpressure(self):
        server=self.listen(max_connections=1,request_deadline=3)
        slow=self.socket_to(server)
        eventually(lambda:self.count_active(server)==1)
        extra=self.socket_to(server)
        response=self.receive(extra)
        self.assertIn(b'503 Service Unavailable',response)
        self.assertIn(b'Retry-After: 1',response)
        slow.close()
        eventually(lambda:self.count_active(server)==0)
        self.assertEqual(self.request(server,'/healthz')[0],200)

    def test_absolute_deadline_slow_header_and_body(self):
        server=self.listen(max_connections=1, request_deadline=0.6)
        slow=self.socket_to(server)
        slow.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost:')
        eventually(lambda:self.count_active(server)==1)
        start=time.monotonic()
        # Socket stays active, but the absolute timer still frees it.
        for _ in range(8):
            time.sleep(0.12)
            try:
                slow.sendall(b'8')
            except OSError:
                break
        eventually(lambda:self.count_active(server)==0)
        self.assertLess(time.monotonic()-start,3)
        slow.close()
        denied=self.socket_to(server)
        host=f'127.0.0.1:{server.server_port}'.encode()
        denied.sendall(b'POST /api/v1/events/ingest HTTP/1.1\r\nHost: '+host+
                       b'\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{')
        eventually(lambda:self.count_active(server)==1)
        eventually(lambda:self.count_active(server)==0)
        self.assertEqual(self.store.telemetry.health(self.p)['stored_events'],0)
        self.assertEqual(self.request(server,'/healthz')[0],200)

    def test_global_rate_budget_and_refill(self):
        # Actual socket rejection + deterministic unit test of refill.
        now=[0.0]
        bucket=TokenBucket(2,2,clock=lambda:now[0])
        self.assertTrue(bucket.take())
        self.assertTrue(bucket.take())
        self.assertFalse(bucket.take())
        now[0]=0.5
        self.assertTrue(bucket.take())
        self.assertFalse(bucket.take())
        server=self.listen(requests_per_second=1)
        server.admission=TokenBucket(1,1,clock=lambda:now[0])
        self.assertEqual(self.request(server,'/healthz')[0],200)
        extra=self.socket_to(server)
        self.assertIn(b'429 Too Many Requests',self.receive(extra))
        now[0]=1.5
        self.assertEqual(self.request(server,'/healthz')[0],200)

    def test_header_budget_and_ambiguous_length(self):
        server=self.listen()
        code,_,_=self.request(server,'/healthz',headers={'X-Long':'a'*33000})
        self.assertEqual(code,431)
        conn=self.socket_to(server)
        conn.sendall(f'POST /api/v1/session HTTP/1.1\r\nHost: localhost:{server.server_port}\r\n'
                     'Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}'.encode())
        self.assertIn(b'400 Bad Request',self.receive(conn))

    def test_storage_capacity_atomic_batch_and_duplicate(self):
        first=self.store.ingest(self.p,{'events':[self.event(1),self.event(2)]})
        self.store.process()
        previous=self.store.export(self.p)
        with self.assertRaises(Problem) as error:
            self.store.ingest(self.p,{'events':[self.event(3),self.event(4)]})
        self.assertEqual(error.exception.code,'storage_capacity')
        self.assertEqual(self.store.export(self.p),previous)
        self.assertEqual(self.store.telemetry.health(self.p)['stored_events'],2)
        self.store.ingest(self.p,{'events':[self.event(3)]})
        self.assertEqual(self.store.telemetry.health(self.p)['capacity']['status'],'full')
        self.assertEqual(self.store.ingest(self.p,{'events':[self.event(1)]})['duplicates'],first['accepted'][:1])
        self.assertEqual(self.store.telemetry.health(self.p)['stored_events'],3)

    def test_capacity_concurrent_tenant_and_restart(self):
        self.store.ingest(self.p,{'events':[self.event(1),self.event(2)]})
        def send(i):
            try:
                return bool(self.store.ingest(self.p,{'events':[self.event(i)]})['accepted'])
            except Problem as ex:
                self.assertEqual(ex.code,'storage_capacity')
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(send,range(3,30))),1)
        other=self.store.authenticate(self.store.identity('b','admin','admin'))
        asset=self.store.create_asset(other,{'hostname':'other','os':'Linux'})
        self.store.ingest(other,{'events':[self.event(1,asset)]})
        restarted=Store(self.store.path,max_stored_events=3)
        self.assertEqual(restarted.telemetry.health(self.p)['stored_events'],3)
        self.assertEqual(restarted.telemetry.health(other)['capacity']['status'],'available')
        with self.assertRaises(Problem):
            restarted.ingest(self.p,{'events':[self.event(100)]})

    def test_disk_guard_does_not_remove_history_or_spend_quota(self):
        self.store.ingest(self.p,{'events':[self.event(1)]})
        before=self.store.export(self.p)
        with patch.object(self.store.capacity,'disk_state',return_value='low'):
            with self.assertRaises(Problem) as error:
                self.store.ingest(self.p,{'events':[self.event(2)]})
            self.assertEqual((error.exception.status,error.exception.code),(503,'storage_pressure'))
            self.assertEqual(self.store.export(self.p),before)
            self.assertEqual(self.store.telemetry.health(self.p)['stored_events'],1)
        self.assertEqual(len(self.store.ingest(self.p,{'events':[self.event(2)]})['accepted']),1)

    def test_bind_failure_and_shutdown_interrupt_connections(self):
        server=self.listen()
        with self.assertRaises(OSError):
            Server(('127.0.0.1',server.server_port),self.store)
        socket_client=self.socket_to(server)
        eventually(lambda:self.count_active(server)==1)
        server.shutdown()
        server.server_close()
        self.assertEqual(self.count_active(server),0)
        try:
            self.assertEqual(socket_client.recv(4096),b'')
        except OSError:
            pass

    def test_missing_database_does_not_get_recreated(self):
        path=Path(self.store.path)
        moved=path.with_suffix('.saved')
        path.rename(moved)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                with self.store.connect():
                    pass
            self.assertFalse(path.exists())
        finally:
            moved.rename(path)

    def test_deadline_keeps_slot_until_started_transaction_finishes(self):
        server=self.listen(max_connections=1,request_deadline=0.6)
        entered,release=threading.Event(),threading.Event()
        ingest=self.store.ingest
        def delayed(*args):
            entered.set()
            if not release.wait(5):
                raise RuntimeError('Test release timeout')
            return ingest(*args)
        payload=json.dumps({'events':[self.event(1)]}).encode()
        with patch.object(self.store,'ingest',side_effect=delayed):
            client=self.socket_to(server)
            header=(f'POST /api/v1/events/ingest HTTP/1.1\r\nHost: localhost:{server.server_port}\r\n'
                    f'Authorization: Bearer {self.token}\r\nContent-Type: application/json\r\n'
                    f'Content-Length: {len(payload)}\r\n\r\n').encode()
            try:
                client.sendall(header+payload)
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.receive(client),b'')
                self.assertEqual(self.count_active(server),1)
            finally:
                release.set()
            eventually(lambda:self.count_active(server)==0)
        self.assertEqual(self.store.telemetry.health(self.p)['stored_events'],1)
        self.assertEqual(len(self.store.ingest(self.p,{'events':[self.event(1)]})['duplicates']),1)
