"""Regression cases for v0.11.1, with isolated local databases and synthetic data."""
import copy
import hashlib
import json
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from bastion.bootstrap import credentials_path, init_lab, recover_lab_admin
from bastion.core import Store, Problem, ZERO, canonical, verify
from bastion.outbox import Dispatcher, JournalBroker
from bastion.server import Handler
from bastion.gateway import Handler as GatewayHandler


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root/'core.sqlite3'
        self.s = Store(self.path)

    def principal(self):
        return self.s.authenticate(self.s.identity('a', 'admin', 'admin'))

    def event(self, asset, **kwargs):
        return {'event_id':'one', 'source_id':'synthetic', 'asset_id':asset['id'],
                'event_time':'2026-11-28T12:00:00Z', 'schema_version':1,
                'attributes':{'event_type':'heartbeat'}} | kwargs

    def identities(self):
        with self.s.connect() as db:
            return db.execute('SELECT COUNT(*) FROM identities').fetchone()[0]

    def test_isolated_init_and_exclusive_output(self):
        a = credentials_path(self.path,'a')
        b = credentials_path(self.root/'other.sqlite3','a')
        self.assertNotEqual(a,b)
        init_lab(self.s,'a',a)
        contents = a.read_bytes()
        other = Store(self.root/'other.sqlite3')
        init_lab(other,'a',b)
        self.assertNotEqual(contents,b.read_bytes())
        with self.assertRaises(FileExistsError):
            init_lab(other,'b',a)
        self.assertEqual(a.read_bytes(),contents)
        with other.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM identities WHERE tenant='b'").fetchone()[0],0)

    def test_init_write_failure_and_concurrent_retry(self):
        output = self.root/'keys.json'
        with patch('bastion.bootstrap.write_credentials',side_effect=OSError('disk error')):
            with self.assertRaises(OSError):
                init_lab(self.s,'a',output)
        self.assertEqual(self.identities(),0)
        self.assertFalse(output.exists())
        def attempt(_):
            try:
                init_lab(self.s,'a',output)
                return True
            except Problem:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(attempt,range(2))),[False,True])
        self.assertEqual(self.identities(),6)
        self.assertEqual(len(json.loads(output.read_text())),6)

    def test_recover_admin_rotates_and_preserves_history(self):
        output = self.root/'recover.json'
        p = self.principal()
        with self.assertRaises(Problem):
            recover_lab_admin(self.s,'a','admin','reason',output)
        self.assertFalse(output.exists())
        asset = self.s.create_asset(p,{'hostname':'one','os':'Linux'})
        with self.s.tx() as db:
            db.execute('UPDATE identities SET expires=0 WHERE id=?',(p['id'],))
            db.execute('INSERT INTO sessions(token_hash,identity_hash,csrf,expires,id,created_at,last_seen) VALUES(?,?,?,?,?,?,?)',
                       ('session',p['token_hash'],'csrf',time.time()+100,'session-id',time.time(),time.time()))
        recover_lab_admin(self.s,'a','admin','expired credentials',output)
        new = self.s.authenticate(json.loads(output.read_text())['admin']['token'])
        self.assertEqual(new['id'],p['id'])
        self.assertEqual(new['version'],p['version']+1)
        self.assertEqual(self.s.list(new,'assets')[0]['id'],asset['id'])
        self.assertEqual(self.s.list(new,'audit')[-1]['body']['action'],'identity.lab.recovered')
        with self.s.connect() as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0],0)
        with self.assertRaises(Problem):
            self.s.list(p,'assets')

    def test_recovery_refuses_federated_tenant(self):
        p = self.principal()
        with self.s.tx() as db:
            db.execute('UPDATE identities SET expires=0 WHERE id=?',(p['id'],))
            db.execute('INSERT INTO federated_policy VALUES(?,?,?,?,?,?)',('a','https://issuer.example','client',1,'digest',time.time()+500))
        with self.assertRaises(Problem) as e:
            recover_lab_admin(self.s,'a','admin','reason',self.root/'keys.json')
        self.assertEqual(e.exception.code,'federated_tenant')

    def test_duplicate_budget_and_audit(self):
        p = self.principal()
        asset = self.s.create_asset(p,{'hostname':'one','os':'Linux'})
        body = {'events':[self.event(asset)]}
        with patch('bastion.telemetry.MAX_REQUESTS_PER_MINUTE',2), patch('bastion.telemetry.time.time',return_value=time.time()):
            first = self.s.ingest(p,body)
            audit_count = len(self.s.list(p,'audit'))
            repeat = self.s.ingest(p,body)
            self.assertEqual(repeat['duplicates'],first['accepted'])
            self.assertEqual(len(self.s.list(p,'audit')),audit_count)
            with self.assertRaises(Problem) as exc:
                self.s.ingest(p,body)
            self.assertEqual(exc.exception.status,429)
            self.assertEqual(len(self.s.list(p,'audit')),audit_count)

    def test_envelope_upgrade_and_tamper(self):
        p = self.principal()
        asset = self.s.create_asset(p,{'hostname':'one','os':'Linux'})
        sequence = self.s.ingest(p,{'events':[self.event(asset)]})['accepted'][0]
        with self.s.tx() as db:
            from retention_fixture import remove_v7
            remove_v7(db)
            db.execute('ALTER TABLE events DROP COLUMN envelope_digest')
            db.execute('DELETE FROM schema_version WHERE version=6')
        self.s = Store(self.path)
        self.assertIn('.pre-v7-',self.s.migration_backup)
        with self.s.tx() as db:
            row = db.execute('SELECT * FROM events WHERE seq=?',(sequence,)).fetchone()
            self.assertEqual(row['envelope_digest'],hashlib.sha256(row['body'].encode()).hexdigest())
            payload = json.loads(row['body'])
            payload['attributes']['event_type']='modified'
            db.execute('UPDATE events SET body=? WHERE seq=?',(canonical(payload),sequence))
        worker = Dispatcher(self.s,'a',JournalBroker(self.root/'broker.sqlite','a'))
        self.assertEqual(worker.run()['failed'],1)
        self.assertEqual(worker.status()['counts']['event']['dead'],1)

    def test_v2_sequence_binding_and_legacy(self):
        p = self.principal()
        self.s.create_asset(p,{'hostname':'one','os':'Linux'})
        bundle = self.s.export(p)
        self.assertEqual(bundle['format'],'bastion-evidence-v2')
        self.assertTrue(verify(bundle,bundle['checkpoint'])['anchored'])
        tampered = copy.deepcopy(bundle)
        tampered['audit'][0]['seq'] += 100
        with self.assertRaises(Problem):
            verify(tampered,bundle['checkpoint'])
        legacy = copy.deepcopy(bundle)
        legacy['format']='bastion-evidence-v1'
        legacy['checkpoint']=legacy['audit'][-1]['hash'] if legacy['audit'] else ZERO
        self.assertTrue(verify(legacy,legacy['checkpoint'])['valid'])

    def test_overview_full_scope_and_order(self):
        p = self.principal()
        scoped = self.s.access.issue(p,{'subject':'reader','role':'analyst','ttl_seconds':3600,'policy':
                                     {'groups':['lab'],'max_sensitivity':'internal','assigned_only':False}})
        reader = self.s.authenticate(scoped['token'])
        asset = self.s.create_asset(p,{'hostname':'one','os':'Linux'})
        hidden = self.s.create_asset(p,{'hostname':'secret','os':'Linux','group':'hidden'})
        with self.s.tx() as db:
            for i in range(505):
                obj = self.s.base(p,hostname=f'host-{i}',os='Linux',group='lab',sensitivity='internal')
                db.execute('INSERT INTO objects VALUES(?,?,?,?,?)',('a','assets',obj['id'],1,canonical(obj)))
            for i in range(10):
                obj = self.s.base(p,asset_id=asset['id'],title=f'alert-{i}')
                obj['created_at'] = f'2026-11-{i+1:02d}T00:00:00Z'
                db.execute('INSERT INTO objects VALUES(?,?,?,?,?)',('a','alerts',obj['id'],1,canonical(obj)))
            obj = self.s.base(p,asset_id=hidden['id'],title='hidden alert')
            db.execute('INSERT INTO objects VALUES(?,?,?,?,?)',('a','alerts',obj['id'],1,canonical(obj)))
        result = self.s.overview(reader)
        self.assertEqual(result['counts']['assets'],506)
        self.assertEqual(result['counts']['alerts'],10)
        self.assertEqual([x['title'] for x in result['recent_alerts']],[f'alert-{i}' for i in range(9,3,-1)])
        self.assertEqual(self.s.overview(p)['counts']['assets'],507)

    def test_presence_thresholds(self):
        p = self.principal()
        asset = self.s.create_asset(p,{'hostname':'one','os':'Linux','heartbeat_interval_seconds':10})
        self.assertEqual(self.s.list(p,'assets')[0]['presence'],'unknown')
        self.s.ingest(p,{'events':[self.event(asset)]})
        last = self.s.list(p,'assets')[0]
        stamp = datetime.fromisoformat(last['last_seen']).timestamp()
        for delta, state in ((0,'online'),(19,'online'),(20,'stale'),(49,'stale'),(50,'offline')):
            self.assertEqual(self.s.asset_presence(last,stamp+delta)['presence'],state)
            with patch('bastion.core.time.time',return_value=stamp+delta):
                self.assertEqual(self.s.list(p,'assets')[0]['presence'],state)

    def test_stale_principal_read_paths(self):
        p = self.principal()
        with self.s.tx() as db:
            db.execute('UPDATE identities SET version=version+1 WHERE id=?',(p['id'],))
        for read in (lambda:self.s.collection(p,'assets'), lambda:self.s.overview(p),
                     lambda:self.s.search(p,{}), lambda:self.s.export(p),
                     lambda:self.s.telemetry.health(p), lambda:self.s.posture.list(p),
                     lambda:self.s.access.list_identities(p), lambda:self.s.access.sessions(p),
                     lambda:Dispatcher(self.s,'a').status(p)):
            with self.assertRaises(Problem) as exc:
                read()
            self.assertEqual(exc.exception.status,401)

    def test_http_disconnect_during_headers_or_body(self):
        for cls in (Handler, GatewayHandler):
            for error in (BrokenPipeError, ConnectionResetError, TimeoutError):
                for at in ('end_headers','write'):
                    handler = object.__new__(cls)
                    handler.request_id='test'
                    handler.send_response=Mock()
                    handler.send_header=Mock()
                    handler.end_headers=Mock(side_effect=error if at=='end_headers' else None)
                    handler.wfile=Mock()
                    handler.wfile.write=Mock(side_effect=error if at=='write' else None)
                    handler.reply(200,{'ok':True})
                    self.assertTrue(handler.close_connection)
                    handler.send_response.assert_called_once_with(200)

    def test_extreme_date_atomic_batch(self):
        p = self.principal()
        asset = self.s.create_asset(p,{'hostname':'one','os':'Linux'})
        for value in ('0001-01-01T00:00:00+01:00','9999-12-31T23:59:59-01:00'):
            with self.assertRaises(Problem) as exc:
                self.s.ingest(p,{'events':[self.event(asset),self.event(asset,event_id='two',event_time=value)]})
            self.assertEqual(exc.exception.status,400)
            self.assertEqual(self.s.search(p,{})['items'],[])
