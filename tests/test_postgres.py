"""Real PostgreSQL integration suite (required by the dedicated CI job)."""
import hashlib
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
        cls.roles = ['bg_a_'+cls.suffix, 'bg_b_'+cls.suffix]
        cls.password = uuid.uuid4().hex
        with psycopg.connect(ADMIN_DSN, autocommit=True) as db:
            db.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(cls.database)))
            for role in cls.roles:
                db.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE')
                           .format(sql.Identifier(role),sql.Literal(cls.password)))
        cls.addClassCleanup(cls.cleanup)
        cls.db_admin = make_conninfo(ADMIN_DSN, dbname=cls.database)
        cls.dsn = [make_conninfo(cls.db_admin, user=role,password=cls.password) for role in cls.roles]
        cls.migrations = migrate(cls.db_admin)
        bind(cls.db_admin,'alpha',cls.roles[0])
        bind(cls.db_admin,'beta',cls.roles[1])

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
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'db.sqlite3'
            source = Store(path)
            creds,p,collector,asset,event = self.seed(source,'alpha')
            other_creds,*_ = self.seed(source,'beta')
            expected = source.export(p)
            target = self.store()
            report = import_tenant(path,target)
            self.assertTrue(report['verified'])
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

    def test_03_rls_and_outbox(self):
        # All core tables are protected even without application tenant predicates.
        from bastion.pg_import import TABLES
        with self.psycopg.connect(self.dsn[0]) as db:
            for table in (*TABLES,'tenant_counters','outbox'):
                self.assertFalse(db.execute(f'SELECT 1 FROM bastion.{table} WHERE tenant=%s',('beta',)).fetchone(),table)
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


if __name__ == '__main__':
    unittest.main()
