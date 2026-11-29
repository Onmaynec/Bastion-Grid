import http.client
import json
import pathlib
import ssl
import tempfile
import threading
import time
import unittest
from bastion.core import Store, Problem
from bastion.gateway import Gateway, server_context
from bastion.gateway_access import Enrollment
from bastion.collector import Collector, config_file, enroll
from bastion.collector_spool import private_key_file
try:
    from tools.gateway_fixture import Certificates
except ImportError:
    Certificates = None


@unittest.skipUnless(Certificates, 'Install requirements-oidc.txt for TLS fixtures')
class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory=pathlib.Path(self.temp.name)
        self.store=Store(self.directory/'source.sqlite3')
        self.admin=self.store.authenticate(self.store.identity('alpha','admin','admin'))
        self.token=self.store.identity('alpha','collector','collector')
        self.collector=self.store.authenticate(self.token)
        self.asset=self.store.create_asset(self.admin,{'hostname':'one','os':'Linux'})
        self.store.telemetry.create_source(self.admin,{'name':'A','source_id':'s1','collector_id':self.collector['id'],
                                                        'asset_ids':[self.asset['id']]})
        self.certs=Certificates(self.directory)
        self.server=Gateway(('127.0.0.1',0),self.store,'alpha',server_context(**{
            k:self.certs.server[k] for k in ('certificate','key','ca')}))
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.enrollment=self.server.enrollment

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self,path,body=None,leaf='client',headers=None,context=None,raw=None):
        context=context or self.certs.client_context(getattr(self.certs,leaf) if leaf else None)
        connection=http.client.HTTPSConnection('127.0.0.1',self.server.server_port,context=context,timeout=5)
        try:
            data=raw if raw is not None else json.dumps(body).encode() if body is not None else None
            connection.request('POST' if data is not None else 'GET',path,body=data,
                               headers={'Content-Type':'application/json'} | (headers or {}))
            response=connection.getresponse()
            return response.status,json.loads(response.read()),dict(response.getheaders())
        finally:
            connection.close()

    def issue(self,cert=None):
        return self.enrollment.issue(self.collector['id'],(cert or self.certs.client)['fingerprint'])

    def enroll(self):
        code=self.issue()
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':code})[0],200)
        return code

    def event(self,**changes):
        return {'event_id':'e1','source_id':'s1','asset_id':self.asset['id'],'event_time':'2026-11-28T12:00:00Z',
                'schema_version':2,'attributes':{'event_type':'authentication'}} | changes

    def ingest(self,*events,**kwargs):
        return self.request('/api/v1/events/ingest',{'events':list(events)},**kwargs)

    def test_mtls_enrollment_and_durable_dedup(self):
        self.assertEqual(self.ingest(self.event())[0],401)
        code=self.issue()
        with self.assertRaises(Problem):
            self.store.authenticate(self.token)
        with self.assertRaises(Problem):
            self.store.ingest(self.collector,{'events':[self.event()]})
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':code},leaf='other')[0],401)
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':'wrong'})[0],401)
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':code})[0],200)
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':code})[0],401)
        status,ack,_=self.ingest(self.event())
        self.assertEqual(status,200)
        self.assertTrue(ack['durable'])
        self.assertEqual(self.ingest(self.event())[1]['duplicates'],ack['accepted'])
        self.assertEqual(self.ingest(self.event(attributes={'event_type':'changed'}))[0],409)
        item=self.store.search(self.admin,{})['items'][0]
        self.assertEqual(item['origin']['mode'],'mtls')
        self.assertEqual(item['parser_version'],'canonical-v2')
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM delivery_queue WHERE stream='event'").fetchone()[0],1)
            self.assertIsNone(db.execute('SELECT enrollment_hash FROM gateway_collectors').fetchone()[0])

    def test_mtls_tls_and_source_scope(self):
        self.enroll()
        with self.assertRaises((ssl.SSLError,OSError,http.client.HTTPException)):
            self.request('/api/v1/gateway/schemas',leaf=None)
        rogue=self.directory/'rogue';rogue.mkdir()
        attacker=Certificates(rogue)
        context=self.certs.client_context(attacker.client)
        with self.assertRaises((ssl.SSLError,OSError,http.client.HTTPException)):
            self.request('/api/v1/gateway/schemas',context=context)
        self.assertEqual(self.request('/api/v1/gateway/schemas',leaf='other')[0],401)
        self.assertEqual(self.ingest(self.event(source_id='missing'))[0],403)
        self.assertEqual(self.ingest(self.event(asset_id='missing'))[0],403)
        self.assertEqual(self.ingest(self.event(tenant_id='beta'))[0],400)
        self.assertEqual(self.ingest(self.event(),headers={'Authorization':'Bearer bogus'})[0],400)

    def test_mtls_expiry_rotation_and_revocation(self):
        code=self.issue()
        with self.store.tx() as db:
            db.execute('UPDATE gateway_collectors SET expires=0')
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':code})[0],401)
        self.enroll()
        stale=self.enrollment.principal(self.certs.client['fingerprint'])
        code2=self.issue(self.certs.other)
        self.assertEqual(self.ingest(self.event())[0],401)
        with self.assertRaises(Problem):
            self.store.ingest(stale,{'events':[self.event()]})
        self.assertEqual(self.request('/api/v1/gateway/enroll',{'code':code2},leaf='other')[0],200)
        self.assertEqual(self.ingest(self.event(),leaf='other')[0],200)
        self.enrollment.revoke(self.collector['id'])
        self.assertEqual(self.ingest(self.event(),leaf='other')[0],401)
        with self.assertRaises(Problem):
            self.store.authenticate(self.token)

    def test_schema_registry_and_atomic_validation(self):
        self.enroll()
        result=self.request('/api/v1/gateway/schemas')[1]
        self.assertEqual([x['version'] for x in result['schemas']],[1,2])
        for bad in (self.event(schema_version=9),self.event(schema_version=True),self.event(attributes={}),
                    self.event(attributes={'event_type':'bad name'}),self.event(attributes={'event_type':'a','oversize':'x'*17000})):
            self.assertGreaterEqual(self.ingest(self.event(),bad)[0],400)
        self.assertEqual(self.request('/api/v1/events/ingest',raw=b'{"events":[],"events":[]}')[0],400)
        self.assertEqual(self.store.search(self.admin,{})['items'],[])
        self.assertEqual(self.ingest(self.event(schema_version=1,attributes={}))[0],200)
        self.store.telemetry.set_quotas(self.admin,{'max_events_per_minute':10,'max_bytes_per_day':1024,
                                                   'max_pending':1},1)
        code,_,headers=self.ingest(self.event(event_id='e2'))
        self.assertEqual(code,429)
        self.assertIn('Retry-After',headers)

    def test_mtls_collector_spool(self):
        code=self.issue()
        key=self.directory/'spool-key.txt';private_key_file(key)
        config={'url':f'https://127.0.0.1:{self.server.server_port}','source_id':'s1','asset_id':self.asset['id'],
                'spool':str(self.directory/'spool.sqlite3'),'spool_key_file':str(key)} | {k:self.certs.client[k] for k in ('certificate','key','ca')}
        path=self.directory/'config.json';path.write_text(json.dumps(config),encoding='utf-8')
        secret=self.directory/'code.txt';secret.write_text(code,encoding='utf-8')
        self.assertTrue(enroll(config_file(path),secret)['enrolled'])
        collector=Collector(config_file(path))
        self.assertTrue(collector.status()['encrypted'])
        self.assertTrue(collector.sample())
        self.assertNotIn(b'endpoint_heartbeat', (self.directory/'spool.sqlite3').read_bytes())
        self.assertEqual(collector.flush(),1)
        self.assertEqual(collector.status()['queued'],0)
        self.assertTrue(collector.sample())
        self.enrollment.revoke(self.collector['id'])
        self.assertEqual(collector.flush(),0)
        self.assertEqual(collector.status()['blocked'],1)
