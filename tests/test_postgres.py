"""Real PostgreSQL integration suite (required by the dedicated CI job)."""
import hashlib
import http.client
import json
import threading
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bastion.core import Store, Problem, verify

ADMIN_DSN = os.environ.get('BASTION_TEST_ADMIN_DSN')


@unittest.skipUnless(ADMIN_DSN, 'Dedicated PostgreSQL service not configured')
class PostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        from bastion.pg_admin import migrate, bind
        cls.psycopg, cls.sql = psycopg, sql
        cls.make_conninfo = staticmethod(make_conninfo)
        cls.admin = conninfo_to_dict(ADMIN_DSN)
        cls.suffix = uuid.uuid4().hex[:12]
        cls.database = 'bg_test_'+cls.suffix
        cls.roles = ['bg_a_'+cls.suffix, 'bg_b_'+cls.suffix, 'bg_u_'+cls.suffix, 'bg_r_'+cls.suffix]
        cls.password = uuid.uuid4().hex
        with psycopg.connect(ADMIN_DSN, autocommit=True) as db:
            db.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(cls.database)))
            for role in cls.roles:
                db.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE')
                           .format(sql.Identifier(role),sql.Literal(cls.password)))
        cls.addClassCleanup(cls.cleanup)
        cls.db_admin = make_conninfo(ADMIN_DSN, dbname=cls.database)
        cls.dsn = [make_conninfo(cls.db_admin, user=role,password=cls.password) for role in cls.roles]
        # Apply released v0.8 schema first, preserve populated rows on 002 upgrade.
        from unittest.mock import patch
        from bastion.pg_admin import migration_files
        files=migration_files()
        with patch('bastion.pg_admin.migration_files',return_value={1:files[1]}):
            self_v1=migrate(cls.db_admin)
        with psycopg.connect(cls.db_admin) as db:
            db.execute("INSERT INTO bastion.identities(token_hash,tenant,subject,role,expires,id,policy) "
                       "VALUES('upgrade-hash','upgrade-check','old-operator','admin',%s,'upgrade-id',%s)",
                       (time.time()+86400,'{"groups":["*"],"max_sensitivity":"restricted","assigned_only":false}'))
            db.execute("INSERT INTO bastion.sessions(token_hash,identity_hash,csrf,expires,id,tenant) "
                       "VALUES('upgrade-cookie','upgrade-hash','upgrade-csrf',%s,'upgrade-session','upgrade-check')",
                       (time.time()+3600,))
        with patch('bastion.pg_admin.migration_files',return_value={1:files[1],2:files[2]}):
            self_v2=migrate(cls.db_admin)
        bind(cls.db_admin,'upgrade-check',cls.roles[2])
        with psycopg.connect(cls.dsn[2]) as db:
            db.execute("INSERT INTO bastion.events(tenant,source_id,event_id,event_time,body,digest) "
                       "VALUES('upgrade-check','legacy-source','legacy-event','2026-11-28T00:00:00Z','{}','legacy-digest')")
            db.execute("INSERT INTO bastion.audit(tenant,body,prev_hash,hash) "
                       "VALUES('upgrade-check','{"+'"action":"legacy"'+ "}','old-prev','old-hash')")
        cls.migrations=migrate(cls.db_admin)
        assert cls.migrations[1]==self_v1[1] and cls.migrations[2]==self_v2[2]
        cls.broker_dir=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.broker_dir.cleanup)
        bind(cls.db_admin,'alpha',cls.roles[0])
        bind(cls.db_admin,'beta',cls.roles[1])
        bind(cls.db_admin,'retention-qa',cls.roles[3])

    @classmethod
    def cleanup(cls):
        with cls.psycopg.connect(ADMIN_DSN, autocommit=True) as db:
            for name in [cls.database, cls.database+'_restored']:
                db.execute(cls.sql.SQL('DROP DATABASE IF EXISTS {} WITH (FORCE)').format(cls.sql.Identifier(name)))
            for role in cls.roles:
                db.execute(cls.sql.SQL('DROP ROLE IF EXISTS {}').format(cls.sql.Identifier(role)))

    def store(self, index=0, dbname=None):
        from bastion.postgres import PostgresStore
        dsn = self.dsn[index]
        if dbname:
            dsn = self.make_conninfo(dsn,dbname=dbname)
        store = PostgresStore(dsn,['alpha','beta'][index],pool_size=4)
        self.addCleanup(store.close)
        return store

    def test_00_pg_upgrade_v08_preserves_lab_session(self):
        with self.psycopg.connect(self.db_admin) as db:
            self.assertEqual(db.execute("SELECT subject,auth_method,oidc_issuer,oidc_sub FROM bastion.identities "
                                       "WHERE tenant='upgrade-check'").fetchone(),('old-operator','lab',None,None))
            self.assertEqual(db.execute("SELECT token_hash,auth_method,acr,policy_digest FROM bastion.sessions "
                                       "WHERE tenant='upgrade-check'").fetchone(),('upgrade-cookie','lab',None,None))
            self.assertEqual(db.execute("SELECT stream,state,COUNT(*) FROM bastion.delivery_queue "
                                       "WHERE tenant='upgrade-check' GROUP BY stream,state ORDER BY stream").fetchall(),
                             [('audit','pending',1),('event','pending',1)])
            self.assertEqual(db.execute("SELECT envelope_digest FROM bastion.events WHERE tenant='upgrade-check'").fetchone()[0],
                             hashlib.sha256(b'{}').hexdigest())

    def test_01_migrations_and_role_rejection(self):
        from bastion.pg_admin import migrate, bind
        from bastion.postgres import PostgresStore
        self.assertEqual(migrate(self.db_admin), self.migrations)
        with self.assertRaises(RuntimeError):
            bind(self.db_admin,'beta',self.roles[0])
        with self.assertRaises(RuntimeError):
            PostgresStore(self.dsn[0],'beta')
        with self.assertRaises(RuntimeError):
            PostgresStore(self.db_admin,'alpha')
        with self.psycopg.connect(self.db_admin) as db:
            db.execute("UPDATE bastion.storage_migrations SET sha256='changed'")
        try:
            with self.assertRaises(RuntimeError):
                PostgresStore(self.dsn[0],'alpha')
            with self.assertRaises(RuntimeError):
                migrate(self.db_admin)
        finally:
            with self.psycopg.connect(self.db_admin) as db:
                for version, sha in self.migrations.items():
                    db.execute('UPDATE bastion.storage_migrations SET sha256=%s WHERE version=%s',(sha,version))

    @staticmethod
    def seed(store, tenant):
        credentials = {subject:store.identity(tenant,subject,role) for subject,role in
                       [('operator','admin'),('lead','lead'),('collector','collector')]}
        p = store.authenticate(credentials['operator'])
        lead = store.authenticate(credentials['lead'])
        collector = store.authenticate(credentials['collector'])
        asset = store.create_asset(p,{'hostname':'host-'+tenant,'os':'Linux'})
        rule = store.rule(p,{'name':'Failed login','field':'outcome','operator':'eq','value':'failure','severity':'high'})
        store.publish(lead,rule['id'],rule['version'])
        store.telemetry.create_source(p,{'name':'Collector','source_id':'s1','collector_id':collector['id'],
                                                'asset_ids':[asset['id']]})
        event = {'event_id':'event-1','source_id':'s1','asset_id':asset['id'],'event_time':'2026-11-14T07:00:00Z',
                 'schema_version':1,'attributes':{'event_type':'authentication','outcome':'failure'}}
        store.telemetry.set_quotas(p,{'max_events_per_minute':1000,'max_bytes_per_day':1048576,'max_pending':500},1)
        store.ingest(collector,{'events':[event]})
        store.process()
        alert = store.list(p,'alerts')[0]
        case = store.create_case(p,{'title':'Lab','owner':'operator','alert_id':alert['id']},'case-key')
        store.evidence(p,{'case_id':case['id'],'name':'Note','content':'Проверка evidence'})
        store.posture.ingest(p,{'source':'manual','observed_at':'2026-11-14T07:00:00Z','findings':[
            {'external_id':'finding-1','asset_id':asset['id'],'title':'Example','component':'demo',
             'component_version':'1','vulnerability_id':'LAB-1','severity':'high'}]})
        with store.tx() as db:
            db.execute('INSERT INTO sessions(token_hash,identity_hash,csrf,expires,id,created_at,last_seen) VALUES(?,?,?,?,?,?,?)',
                       (hashlib.sha256(('cookie-'+tenant).encode()).hexdigest(),p['token_hash'],'csrf',time.time()+3600,'session-'+tenant,time.time(),time.time()))
        return credentials,p,collector,asset,event

    def test_02_import_and_workflow(self):
        from bastion.pg_import import import_tenant, TABLES
        from bastion.outbox import Dispatcher, JournalBroker
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'db.sqlite3'
            source = Store(path)
            creds,p,collector,asset,event = self.seed(source,'alpha')
            other_creds,*_ = self.seed(source,'beta')
            broker=JournalBroker(Path(self.broker_dir.name)/'alpha.sqlite','alpha')
            self.assertGreater(Dispatcher(source,'alpha',broker).run()['delivered'],0)
            before_delivery=Dispatcher(source,'alpha').status()
            expected = source.export(p)
            target = self.store()
            report = import_tenant(path,target)
            self.assertTrue(report['verified'])
            self.assertEqual(Dispatcher(target,'alpha').status(),before_delivery)
            self.assertEqual(Dispatcher(target,'alpha',broker).run()['delivered'],0)
            self.assertEqual(set(report['tables']),set(TABLES))
            self.assertEqual(report['checkpoint'],expected['checkpoint'])
            self.assertEqual(target.export(target.authenticate(creds['operator'])),expected)
            self.assertTrue(verify(expected)['valid'])
            with self.assertRaises(Problem):
                target.authenticate(other_creds['operator'])
            self.assertEqual(target.access.sessions(p)['items'][0]['id'],'session-alpha')
            self.assertEqual(target.posture.list(p)['items'],source.posture.list(p)['items'])
            before = target.export(p)
            with self.assertRaises(ValueError):
                import_tenant(path,target)
            self.assertEqual(target.export(p),before)
            other = self.store(1)
            # Same SQLite file, second isolated tenant retains its own original sequences.
            self.assertTrue(import_tenant(path,other)['verified'])
            self.assertEqual(other.export(other.authenticate(other_creds['operator'])),
                             source.export(source.authenticate(other_creds['operator'])))
            event2 = event | {'event_id':'event-2'}
            with ThreadPoolExecutor(max_workers=4) as pool:
                receipts = list(pool.map(lambda _:target.ingest(collector,{'events':[event2]}),range(12)))
            self.assertEqual(sum(len(r['accepted']) for r in receipts),1)
            self.assertEqual(sum(len(r['duplicates']) for r in receipts),11)
            self.assertEqual(target.process(),1)
            results = target.search(p,{'event_type':'authentication','outcome':'failure','limit':1})
            self.assertIsNotNone(results['next_cursor'])
            self.assertEqual(len(target.search(p,{'after':results['next_cursor']})['items']),1)
            self.assertEqual(target.telemetry.health(p)['profile'],'local-postgresql')
            self.assertTrue(verify(target.export(p))['valid'])
            self.assertEqual(target.expire_responses(),0)
            target.capacity.max_stored_events = 2
            before = target.export(p)
            retry = target.ingest(collector, {'events':[event2]})
            self.assertEqual(len(retry['duplicates']),1)
            with self.assertRaises(Problem) as capacity:
                target.ingest(collector, {'events':[event | {'event_id':'capacity-test'}]})
            self.assertEqual(capacity.exception.code, 'storage_capacity')
            self.assertEqual(target.export(p),before)
            self.assertEqual(target.telemetry.health(p)['capacity']['status'],'full')
            self.assertEqual(other.telemetry.health(other.authenticate(other_creds['operator']))['capacity']['status'],'available')
            target.capacity.max_stored_events = 1_000_000

    def test_03_rls_and_outbox(self):
        # All core tables are protected even without application tenant predicates.
        from bastion.pg_import import TABLES
        with self.psycopg.connect(self.dsn[0]) as db:
            for table in (*TABLES,'tenant_counters','outbox','retention_usage'):
                self.assertFalse(db.execute(f'SELECT 1 FROM bastion.{table} WHERE tenant=%s',('beta',)).fetchone(),table)
                self.assertTrue(all(row[0]=='alpha' for row in db.execute(f'SELECT DISTINCT tenant FROM bastion.{table}')),table)
                flags = db.execute("SELECT relrowsecurity,relforcerowsecurity FROM pg_class c JOIN pg_namespace n "
                                   "ON n.oid=c.relnamespace WHERE n.nspname='bastion' AND c.relname=%s",(table,)).fetchone()
                self.assertEqual(flags,(True,True),table)
            db.execute("SET LOCAL bastion.tenant='beta'")
            self.assertEqual(db.execute('SELECT bastion.bound_tenant()').fetchone()[0],'alpha')
            self.assertEqual(db.execute("UPDATE bastion.objects SET version=99 WHERE tenant='beta'").rowcount,0)
            self.assertEqual(db.execute("DELETE FROM bastion.sessions WHERE tenant='beta'").rowcount,0)
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                with db.transaction():
                    db.execute("INSERT INTO bastion.objects VALUES('beta','assets','test',1,'{}')")
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                with db.transaction():
                    db.execute('SELECT * FROM bastion.tenant_roles')
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                with db.transaction():
                    db.execute("SET ROLE "+self.roles[1])
            with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                with db.transaction():
                    db.execute("SET LOCAL row_security=off")
                    db.execute('SELECT * FROM bastion.objects')
        target = self.store()
        with target.connect() as db:
            count = db.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
            self.assertGreater(count,0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0],count)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM outbox o JOIN audit a ON a.tenant=o.tenant AND a.seq=o.audit_seq '
                                        'WHERE o.audit_hash<>a.hash OR o.payload<>a.body').fetchone()[0],0)
        with self.assertRaises(ValueError):
            with target.tx() as db:
                target.audit(db,{'tenant':'alpha','subject':'fixture'},'test.rollback','fixture')
                raise ValueError('controlled rollback')
        with target.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0],count)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM audit').fetchone()[0],count)

    def test_04_backup_restore(self):
        from psycopg.conninfo import conninfo_to_dict
        restored = self.database+'_restored'
        env = os.environ.copy()
        for key,value in conninfo_to_dict(self.db_admin).items():
            variable = {'host':'PGHOST','port':'PGPORT','user':'PGUSER','password':'PGPASSWORD',
                        'sslmode':'PGSSLMODE'}.get(key)
            if variable:
                env[variable] = value
        with tempfile.TemporaryDirectory() as directory:
            dump = str(Path(directory)/'backup.dump')
            subprocess.run(['pg_dump','--format=custom','--file',dump,'--dbname',self.database],env=env,check=True)
            with self.psycopg.connect(ADMIN_DSN,autocommit=True) as db:
                db.execute(self.sql.SQL('CREATE DATABASE {}').format(self.sql.Identifier(restored)))
            subprocess.run(['pg_restore','--exit-on-error','--dbname',restored,dump],env=env,check=True)
        for i,tenant in enumerate(['alpha','beta']):
            original,target = self.store(i),self.store(i,restored)
            p = {'tenant':tenant,'subject':'verification','role':'admin'}
            self.assertEqual(target.export(p),original.export(p))
            self.assertTrue(verify(target.export(p))['valid'])
            with target.connect() as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0],len(target.export(p)['audit']))
            from bastion.outbox import Dispatcher
            self.assertEqual(Dispatcher(target,tenant).status(),Dispatcher(original,tenant).status())

    def test_05_http_postgres_profile(self):
        from bastion.server import Server
        store=self.store()
        token=store.identity('alpha','http-operator','admin')
        other=self.store(1).identity('beta','http-operator','admin')
        with Server(('127.0.0.1',0),store) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            def request(path,method='GET',body=None,headers=None):
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=8)
                try:
                    conn.request(method,path,json.dumps(body) if body is not None else None,
                                 {'Content-Type':'application/json'} | (headers or {}))
                    response=conn.getresponse()
                    return response.status,dict(response.getheaders()),json.loads(response.read())
                finally:
                    conn.close()
            try:
                self.assertEqual(request('/healthz')[2]['storage'],'postgresql')
                self.assertEqual(request('/api/v1/assets',headers={'Authorization':'Bearer '+other})[0],401)
                status,headers,result=request('/api/v1/session','POST',{'token':token})
                self.assertEqual(status,200)
                cookie={'Cookie':headers['Set-Cookie'].split(';')[0],'X-CSRF-Token':result['csrf']}
                for resource in ['assets','rules','alerts','cases','responses','evidence','audit','identities',
                                 'sessions','telemetry/sources','posture/findings']:
                    code,_,payload=request('/api/v1/'+resource+'?limit=1',headers=cookie)
                    self.assertEqual(code,200,resource)
                    self.assertIn('next_cursor',payload)
                    self.assertLessEqual(len(payload['items']),1)
                self.assertEqual(request('/api/v1/telemetry/health',headers=cookie)[2]['profile'],'local-postgresql')
                self.assertEqual(request('/api/v1/assets','POST',{'hostname':'pg-http','os':'Linux'},cookie)[0],200)
                self.assertEqual(request('/api/v1/logout','POST',{},cookie)[0],200)
                self.assertEqual(request('/api/v1/assets',headers=cookie)[0],401)
            finally:
                server.shutdown()
                thread.join()

    def test_06_pg_oidc_and_rls(self):
        from tools.oidc_fixture import Provider
        from urllib.parse import urlsplit, parse_qs
        store=self.store()
        token=store.identity('alpha','old-lab-human','admin')
        with tempfile.TemporaryDirectory() as directory:
            provider=Provider(directory)
            try:
                with __import__('bastion.server',fromlist=['Server']).Server(('127.0.0.1',0),store) as server:
                    server.federation=provider.federation(store,f'http://127.0.0.1:{server.server_port}/api/v1/oidc/callback')
                    thread=threading.Thread(target=server.serve_forever,daemon=True)
                    thread.start()
                    def call(path,method='GET',body=None,headers=None):
                        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=10)
                        try:
                            conn.request(method,path,json.dumps(body) if body is not None else None,
                                         {'Content-Type':'application/json',**(headers or {})})
                            r=conn.getresponse()
                            return r.status,r.getheaders(),r.read()
                        finally:
                            conn.close()
                    try:
                        self.assertEqual(call('/api/v1/assets',headers={'Authorization':'Bearer '+token})[0],401)
                        status,headers,raw=call('/api/v1/oidc/start','POST',{})
                        self.assertEqual(status,200)
                        url=urlsplit(json.loads(raw)['authorization_url'])
                        flow=next(v.split(';')[0] for k,v in headers if k.lower()=='set-cookie')
                        conn=http.client.HTTPSConnection(url.hostname,url.port,context=provider.context,timeout=10)
                        conn.request('GET',url.path+'?'+url.query)
                        response=conn.getresponse()
                        location=urlsplit(response.getheader('Location'));response.read();conn.close()
                        status,headers,_=call(location.path+'?'+location.query,headers={'Cookie':flow})
                        self.assertEqual(status,303)
                        self.assertEqual(dict(headers)['Location'],'/')
                        cookie=next(v.split(';')[0] for k,v in headers if k.lower()=='set-cookie' and v.startswith('bg_session='))
                        status,_,raw=call('/api/v1/session',headers={'Cookie':cookie})
                        self.assertEqual(status,200)
                        principal=json.loads(raw)
                        self.assertEqual(principal['auth_method'],'oidc')
                        self.assertEqual(principal['tenant'],'alpha')
                        self.assertEqual(call('/api/v1/assets','POST',{'hostname':'pg-oidc','os':'Linux'},
                                              {'Cookie':cookie,'X-CSRF-Token':principal['csrf']})[0],200)
                        with self.psycopg.connect(self.dsn[1]) as db:
                            self.assertEqual(db.execute("SELECT COUNT(*) FROM bastion.federated_policy").fetchone()[0],0)
                            self.assertEqual(db.execute("SELECT COUNT(*) FROM bastion.identities WHERE auth_method='oidc'").fetchone()[0],0)
                            self.assertEqual(db.execute("SELECT COUNT(*) FROM bastion.sessions WHERE auth_method='oidc'").fetchone()[0],0)
                    finally:
                        server.shutdown()
                        thread.join()
            finally:
                provider.close()



    def test_07_pg_gateway_and_delivery(self):
        from bastion.gateway import Gateway,server_context
        from bastion.outbox import Dispatcher,JournalBroker
        from tools.gateway_fixture import Certificates
        store=self.store()
        p={'tenant':'alpha','role':'admin','subject':'gateway-qa'}
        token=store.identity('alpha','gateway-collector','collector')
        collector=store.authenticate(token)
        asset=store.create_asset(p,{'hostname':'mtls-host','os':'Linux'})
        store.telemetry.create_source(p,{'name':'mTLS','source_id':'gateway-s1','collector_id':collector['id'],
                                          'asset_ids':[asset['id']]})
        with tempfile.TemporaryDirectory() as directory:
            certs=Certificates(directory)
            with Gateway(('127.0.0.1',0),store,'alpha',server_context(**{
                k:certs.server[k] for k in ('certificate','key','ca')})) as server:
                thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
                def call(path,body):
                    conn=http.client.HTTPSConnection('127.0.0.1',server.server_port,
                                                    context=certs.client_context(certs.client),timeout=10)
                    try:
                        conn.request('POST',path,json.dumps(body),{'Content-Type':'application/json'})
                        response=conn.getresponse()
                        return response.status,json.loads(response.read())
                    finally:
                        conn.close()
                try:
                    code=server.enrollment.issue(collector['id'],certs.client['fingerprint'])
                    self.assertEqual(call('/api/v1/gateway/enroll',{'code':code})[0],200)
                    event={'source_id':'gateway-s1','event_id':'mtls-e1','asset_id':asset['id'],
                           'schema_version':2,'event_time':'2026-11-28T00:00:00Z',
                           'attributes':{'event_type':'heartbeat'}}
                    status,ack=call('/api/v1/events/ingest',{'events':[event]})
                    self.assertEqual(status,200)
                    self.assertEqual(call('/api/v1/events/ingest',{'events':[event]})[1]['duplicates'],ack['accepted'])
                    with self.assertRaises(Problem):
                        store.authenticate(token)
                    broker=JournalBroker(Path(self.broker_dir.name)/'alpha.sqlite','alpha')
                    dispatcher=Dispatcher(store,'alpha',broker)
                    self.assertGreater(dispatcher.run(1000)['delivered'],0)
                    self.assertEqual(broker.count(),sum(c['done'] for c in dispatcher.status()['counts'].values()))
                    with self.store(1).connect() as db:
                        self.assertFalse(db.execute("SELECT 1 FROM gateway_collectors WHERE tenant='alpha'").fetchone())
                        self.assertFalse(db.execute("SELECT 1 FROM delivery_queue WHERE tenant='alpha'").fetchone())
                    server.enrollment.revoke(collector['id'])
                    self.assertEqual(call('/api/v1/events/ingest',{'events':[event]})[0],401)
                finally:
                    server.shutdown();thread.join()

    def test_08_pg_parallel_batches_and_scoped_windows(self):
        from bastion.core import DETECTION_BATCH
        from bastion.query import READ_WINDOW
        from unittest.mock import patch
        stores = [self.store(0), self.store(1)]
        principals = [{'tenant':tenant,'subject':'batch-admin','role':'admin'}
                      for tenant in ('alpha','beta')]
        results = []
        for store,p in zip(stores,principals):
            visible = store.create_asset(p,{'hostname':'batch-visible','os':'Linux','group':'batch-visible'})
            hidden = store.create_asset(p,{'hostname':'batch-hidden','os':'Linux','group':'batch-hidden'})
            rule = store.rule(p,{'name':'batch-'+p['tenant'],'field':'event_type',
                                 'operator':'eq','value':'scalability-fixture'})
            rule = store.publish(p|{'subject':'batch-reviewer','role':'lead'},rule['id'],rule['version'])
            events = [{'event_id':f'batch-{n}','source_id':'batch-qa',
                       'asset_id':hidden['id'] if n<READ_WINDOW+2 else visible['id'],
                       'event_time':'2026-11-28T00:00:00Z','schema_version':1,
                       'attributes':{'event_type':'scalability-fixture'}} for n in range(READ_WINDOW+2+DETECTION_BATCH+1)]
            sequences = []
            for start in range(0,len(events),100):
                sequences.extend(store.ingest(p,{'events':events[start:start+100]})['accepted'])
            results.append((rule, sequences, visible, events[-1]))
        from contextlib import ExitStack
        start = threading.Barrier(4)
        overlap = threading.Barrier(2)
        reached = [threading.Event(),threading.Event()]
        def synchronize(index, original):
            def detect(db,row,**kwargs):
                # The first detection in each tenant must be able to hold its
                # write transaction concurrently with the other tenant.
                if not reached[index].is_set():
                    reached[index].set()
                    overlap.wait(timeout=10)
                return original(db,row,**kwargs)
            return detect
        def run(index):
            start.wait(timeout=10)
            return stores[index%2].process(limit=1000)
        with ExitStack() as stack:
            for index,store in enumerate(stores):
                stack.enter_context(patch.object(store,'detect_event',side_effect=synchronize(index,store.detect_event)))
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(run,range(4)))
        self.assertTrue(all(event.is_set() for event in reached))
        self.assertFalse(overlap.broken)
        for store,p,(rule,sequences,asset,event) in zip(stores,principals,results):
            read = p|{'role':'analyst','policy':{'groups':['batch-visible'],'max_sensitivity':'internal','assigned_only':False}}
            seen = []
            cursor = 0
            while cursor is not None:
                page=store.search(read,{'after':cursor,'event_type':'scalability-fixture','limit':5})
                seen.extend(e['sequence'] for e in page['items'])
                cursor=page['next_cursor']
            self.assertEqual(seen,sequences[READ_WINDOW+2:])
            alerts={a['id']:a for a in store.list(p,'alerts') if a['rule_id']==rule['id']}
            ordered=[alerts[row['body']['resource']]['event_seq'] for row in store.list(p,'audit')
                     if row['body']['action']=='alert.created' and row['body']['resource'] in alerts]
            self.assertEqual(ordered,sequences)
            scoped_alerts=store.list(read,'alerts')
            self.assertEqual({a['event_seq'] for a in scoped_alerts},set(seen))
            # A failed effect is rolled back to its savepoint without discarding its healthy neighbour.
            retry_sequences=store.ingest(p,{'events':[event|{'event_id':'batch-poison'},
                                                     event|{'event_id':'batch-healthy'}]})['accepted']
            original=store.detect_event
            def fail(db,row,**kwargs):
                original(db,row,**kwargs)
                if row['seq']==retry_sequences[0]:
                    raise ValueError('synthetic detector failure')
            with patch.object(store,'detect_event',side_effect=fail):
                self.assertEqual(store.process(),1)
            with store.connect() as db:
                rows=db.execute('SELECT seq,work_state FROM events WHERE tenant=? AND seq IN (?,?) ORDER BY seq',
                                (p['tenant'],*retry_sequences)).fetchall()
                self.assertEqual([r['work_state'] for r in rows],['retry','done'])
                self.assertEqual(db.execute('SELECT COUNT(*) FROM detections WHERE tenant=? AND event_seq=?',
                                            (p['tenant'],retry_sequences[0])).fetchone()[0],0)
            self.assertTrue(verify(store.export(p))['valid'])

    def test_09_pg_sbom_reconciliation_and_provenance(self):
        from test_sbom import stamp, cdx, spdx, feed_fixture
        store=self.store(0)
        operator={'tenant':'alpha','subject':'sbom-operator','role':'admin'}
        reviewer=operator|{'subject':'sbom-reviewer','role':'lead'}
        store.identity('alpha','sbom-owner','analyst')
        asset=store.create_asset(operator,{'hostname':'sbom-fixture','os':'Linux'})
        sbom=store.posture.sbom
        mapping=sbom.register_mapping(operator,{'namespace':'cmdb-qa','external_id':'sbom-host','asset_id':asset['id']})
        now=time.time()
        feed=sbom.register_feed(operator,feed_fixture(now,'pg-fixture'))
        payload={'mapping_id':mapping['id'],'feed_id':feed['id'],'source':'sbom-scanner',
                 'scan_id':'pg-1','observed_at':stamp(now-3600),'document':cdx('1.0')}
        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts=list(pool.map(lambda _:sbom.import_scan(operator,payload),range(2)))
        self.assertEqual(sorted(r['duplicate'] for r in receipts),[False,True])
        self.assertEqual(receipts[0]['id'],receipts[1]['id'])
        f=next(item for item in store.posture.list(operator)['items'] if item['asset_id']==asset['id'])
        workflow={'owner':'sbom-owner','due_date':'2099-01-01','reason':'Lab remediation'}
        f=store.posture.update(operator,f['id'],workflow|{'status':'remediation_planned'},f['version'])
        result=sbom.import_scan(operator,payload|{'scan_id':'pg-2','observed_at':stamp(time.time()+1),'document':spdx('2.0')})
        self.assertEqual(result['fixed_candidates'],[f['id']])
        rule=store.rule(operator,{'name':'sbom-case-rule','field':'event_type','operator':'eq','value':'sbom-fixture'})
        rule=store.publish(reviewer,rule['id'],rule['version'])
        store.ingest(operator,{'events':[{'event_id':'sbom-qa-event','source_id':'sbom-qa','asset_id':asset['id'],
            'schema_version':1,'event_time':stamp(now),'attributes':{'event_type':'sbom-fixture'}}]})
        store.process(limit=1000)
        alert=next(r for r in store.list(operator,'alerts') if r['rule_id']==rule['id'])
        case=store.create_case(operator,{'alert_id':alert['id'],'title':'Lab SBOM review','owner':'sbom-owner'},'sbom-case-key')
        evidence=store.evidence(reviewer,{'case_id':case['id'],'name':'recheck','content':'Lab inventory reviewed'})
        f=next(item for item in store.posture.list(operator)['items'] if item['id']==f['id'])
        fixed=store.posture.update(reviewer,f['id'],workflow|{'status':'fixed','evidence_id':evidence['id'],
            'verification_scan_id':result['id']},f['version'])
        self.assertEqual(fixed['fix_confirmation']['reviewed_by'],reviewer['subject'])
        self.assertEqual(sbom.record(operator,'scans',result['id'])['document'],spdx('2.0'))
        other=self.store(1).posture.sbom
        beta=operator|{'tenant':'beta'}
        for route,id_ in [('cmdb',mapping['id']),('feeds',feed['id']),('scans',result['id'])]:
            with self.assertRaises(Problem) as failure:
                other.record(beta,route,id_)
            self.assertEqual(failure.exception.status,404)
        self.assertTrue(verify(store.export(operator))['valid'])

    def test_10_pg_retention_import_and_scoped_prune(self):
        from datetime import datetime, timezone
        from unittest.mock import patch
        from bastion.pg_import import import_tenant
        from bastion.postgres import PostgresStore
        from bastion.outbox import Dispatcher, JournalBroker
        tenant='retention-qa'
        p={'tenant':tenant,'subject':'retention-fixture','role':'admin'}
        old=datetime.fromtimestamp(time.time()-172800,timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            source=Store(root/'source.sqlite3')
            source.identity(tenant,'operator','admin')
            source.retention.configure(p,events_days=1,audit_delivery_days=1,version=0,reason='test policy')
            with patch('bastion.core.utc',return_value=old):
                asset=source.create_asset(p,{'hostname':'retention-fixture','os':'Linux'})
                event={'event_id':'old','source_id':'retention-source','asset_id':asset['id'],
                       'event_time':old,'schema_version':1,'attributes':{'event_type':'routine'}}
                original=source.ingest(p,{'events':[event]})['accepted'][0]
            source.process()
            with source.tx() as db:db.execute('UPDATE events SET accepted_at=? WHERE tenant=?',(time.time()-172800,tenant))
            broker=JournalBroker(root/'broker.sqlite',tenant)
            Dispatcher(source,tenant,broker).run()
            for stream in ('event','audit'):
                file=root/(stream+'.json')
                receipt=source.retention.archive(p,stream,file)
                source.retention.prune(p,file,receipt['sha256'],'verified copy')
            status=source.retention.status(p)
            before=source.export(p)
            target=PostgresStore(self.dsn[3],tenant,pool_size=4)
            self.addCleanup(target.close)
            self.assertTrue(import_tenant(source.path,target)['verified'])
            self.assertEqual(target.retention.status(p),status)
            self.assertEqual(target.export(p),before)
            self.assertEqual(target.ingest(p,{'events':[event]})['duplicates'],[original])
            self.assertEqual(Dispatcher(target,tenant,broker).status(),Dispatcher(source,tenant).status())
            new=event|{'event_id':'new'}
            with patch('bastion.core.utc',return_value=old):
                seq=target.ingest(p,{'events':[new]})['accepted'][0]
            self.assertGreater(seq,original)
            target.process()
            with target.tx() as db:db.execute('UPDATE events SET accepted_at=? WHERE tenant=?',(time.time()-172800,tenant))
            Dispatcher(target,tenant,broker).run()
            file=root/'pg.json'
            archive=target.retention.archive(p,'event',file)
            target.retention.hold(p,'event',str(seq),active=True,version=0,reason='preserve')
            with self.assertRaises(Problem):target.retention.prune(p,file,archive['sha256'],'blocked')
            target.retention.hold(p,'event',str(seq),active=False,version=1,reason='release')
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(lambda _:target.retention.prune(p,file,archive['sha256'],'verified'),range(2)))
            self.assertEqual(sorted(r['deleted'] for r in results),[0,1])
            self.assertEqual(target.retention.status(p)['usage'],{'events':0,'event_bytes':0})
            self.assertEqual(target.ingest(p,{'events':[new]})['duplicates'],[seq])
            afile=root/'pg-audit.json'
            archive=target.retention.archive(p,'audit',afile)
            prior=target.export(p)
            self.assertGreater(target.retention.prune(p,afile,archive['sha256'],'verified')['deleted'],0)
            self.assertEqual(target.export(p)['audit'][:-1],prior['audit'])
            self.assertTrue(verify(target.export(p))['valid'])
            with self.psycopg.connect(self.dsn[3]) as db:
                for table in ('events','delivery_queue','audit','retention_tombstones'):
                    with self.assertRaises(self.psycopg.errors.InsufficientPrivilege):
                        with db.transaction():db.execute(f'DELETE FROM bastion.{table}')
                with self.assertRaises(self.psycopg.errors.RaiseException):
                    with db.transaction():db.execute("SELECT bastion.retention_prune('event',%s,%s)",(seq+100,'f'*64))
            with self.store(0).connect() as db:
                for table in ('retention_policy','retention_holds','retention_archives','retention_tombstones','retention_usage'):
                    self.assertIsNone(db.execute(f'SELECT 1 FROM {table} WHERE tenant=?',(tenant,)).fetchone())
            target.capacity.max_event_bytes=1024**2
            # A large UTF-8 batch must roll back completely on the bound tenant.
            with self.assertRaises(Problem) as failure:
                target.ingest(p,{'events':[event|{'event_id':f'big-{i}','attributes':{'text':'я'*7000}} for i in range(100)]})
            self.assertEqual(failure.exception.code,'storage_capacity')
            self.assertEqual(target.retention.status(p)['usage'],{'events':0,'event_bytes':0})



    def test_11_pg_evidence_vault_after_import_and_live_append(self):
        from bastion import evidence_vault
        from bastion.core import ZERO, canonical, digest
        from test_evidence_vault import write_keys
        store = self.store(1)
        p = store.authenticate(store.identity('beta', 'vault-qa', 'auditor'))
        admin = store.authenticate(store.identity('beta', 'vault-admin', 'admin'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private, public = write_keys(root)
            vault = root/'independent'
            vault.mkdir()
            source = root/'export.json'
            bundle = store.export(p)
            self.assertGreater(len(bundle['evidence']), 0)
            source.write_text(canonical(bundle), encoding='utf-8')
            first = evidence_vault.seal(vault, source, 'beta', private, ZERO, digest(bundle))
            self.assertEqual(first['evidence_count'], len(bundle['evidence']))
            self.assertEqual(first, evidence_vault.verify_vault(vault, 'beta', public, first['head']))
            store.retention.hold(admin, 'tenant', '*', active=True, version=0, reason='Vault QA')
            store.evidence(admin, {'case_id': bundle['evidence'][0]['case_id'],
                                   'name': 'PG evidence', 'content': 'PG custody'})
            updated = store.export(p)
            source.write_text(canonical(updated), encoding='utf-8')
            second = evidence_vault.seal(vault, source, 'beta', private, first['head'], digest(updated))
            self.assertEqual(second['retention_active_holds'], 1)
            self.assertEqual(second['evidence_count'], first['evidence_count']+1)
            self.assertEqual(second, evidence_vault.verify_vault(vault, 'beta', public, second['head']))
            with self.assertRaises(Problem):
                evidence_vault.verify_vault(vault, 'alpha', public, second['head'])
            store.retention.hold(admin, 'tenant', '*', active=False, version=1, reason='Vault QA complete')

if __name__ == '__main__':
    unittest.main()
