import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import patch
from bastion.core import Store, Problem
from bastion.outbox import Dispatcher, JournalBroker, MAX_ATTEMPTS


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.store=Store(self.root/'core.sqlite')
        self.p=self.store.authenticate(self.store.identity('a','admin','admin'))
        self.asset=self.store.create_asset(self.p,{'hostname':'one','os':'Linux'})
        self.broker=JournalBroker(self.root/'broker.sqlite','a')
        self.dispatcher=Dispatcher(self.store,'a',self.broker)

    def event(self,number=1):
        return {'event_id':str(number),'source_id':'s','asset_id':self.asset['id'],'event_time':'2026-11-28T12:00:00Z',
                'schema_version':1,'attributes':{'event_type':'demo'}}

    def ingest(self,*events):
        return self.store.ingest(self.p,{'events':list(events)})

    def counts(self):
        return self.dispatcher.status()['counts']

    def test_outbox_atomic_and_backfill(self):
        initial=self.counts()
        with self.assertRaises(Problem):
            self.ingest(self.event(),self.event(2)|{'asset_id':'missing'})
        self.assertEqual(initial,self.counts())
        self.ingest(self.event())
        self.ingest(self.event())
        self.assertEqual(self.counts()['event']['pending'],1)
        with self.store.connect() as db:
            audits=db.execute('SELECT COUNT(*) FROM audit').fetchone()[0]
        self.assertEqual(self.counts()['audit']['pending'],audits)
        # Recreate the released schema 4 layout and verify forward-only migration.
        with self.store.tx() as db:
            db.execute('DROP TRIGGER event_delivery')
            db.execute('DROP TRIGGER audit_delivery')
            for table in ('delivery_queue','delivery_target','gateway_collectors'):
                db.execute('DROP TABLE '+table)
            from retention_fixture import remove_v7
            remove_v7(db)
            db.execute('ALTER TABLE events DROP COLUMN envelope_digest')
            db.execute('DELETE FROM schema_version WHERE version>=5')
        upgraded=Store(self.root/'core.sqlite')
        self.assertIn('.pre-v7-',upgraded.migration_backup)
        self.assertEqual(Dispatcher(upgraded,'a').status()['counts']['event']['pending'],1)
        with closing(sqlite3.connect(upgraded.migration_backup)) as db:
            self.assertEqual(db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0],4)
        self.assertEqual(Dispatcher(upgraded,'a').status()['counts']['audit']['pending'],audits)

    def test_outbox_lost_ack_and_restart(self):
        self.ingest(self.event())
        claim=self.dispatcher.claim()
        msg=self.dispatcher.message(claim)
        receipt=self.broker.publish(msg)
        # Worker dies after broker commit and before the source ACK.
        self.assertEqual(self.broker.count(),1)
        with self.store.tx() as db:
            db.execute('UPDATE delivery_queue SET lease_until=0 WHERE lease=?',(claim['lease'],))
        worker=Dispatcher(Store(self.root/'core.sqlite'),'a',JournalBroker(self.root/'broker.sqlite','a'))
        second=worker.claim()
        self.assertEqual((second['stream'],second['seq']),(claim['stream'],claim['seq']))
        self.assertFalse(self.dispatcher.finish(claim,receipt=receipt))
        self.assertEqual(worker.broker.publish(worker.message(second)),receipt)
        self.assertTrue(worker.finish(second,receipt=receipt))
        result=worker.run()
        self.assertEqual(result['failed'],0)
        self.assertEqual(worker.broker.count(),sum(c['done'] for c in worker.status()['counts'].values()))

    def test_outbox_failure_retry_and_dlq(self):
        self.ingest(self.event())
        with patch.object(self.broker,'publish',side_effect=OSError('secret payload')):
            self.assertGreater(self.dispatcher.run()['failed'],0)
            self.assertEqual(self.dispatcher.run()['failed'],0)  # no hot loop
            for _ in range(MAX_ATTEMPTS-1):
                with self.store.tx() as db:
                    db.execute("UPDATE delivery_queue SET due=0 WHERE state='retry'")
                self.dispatcher.run()
        dead=self.dispatcher.status()['dead_letters']
        self.assertTrue(dead)
        self.assertNotIn('secret payload',json.dumps(dead))
        event=next(x for x in dead if x['stream']=='event')
        with self.assertRaises(Problem):
            self.dispatcher.retry('event',event['seq'],event['revision']+1,'fix')
        self.dispatcher.retry('event',event['seq'],event['revision'],'recover broker')
        self.assertGreater(self.dispatcher.run()['delivered'],0)
        self.assertEqual(self.counts()['event']['done'],1)

    def test_outbox_poison_does_not_block_healthy(self):
        self.ingest(self.event(),self.event(2))
        with self.store.tx() as db:
            db.execute("UPDATE events SET body='{}' WHERE event_id='1'")
        result=self.dispatcher.run()
        self.assertEqual(result['failed'],1)
        self.assertEqual(self.counts()['event']['dead'],1)
        self.assertEqual(self.counts()['event']['done'],1)

    def test_outbox_concurrent_workers_and_tenant_binding(self):
        self.ingest(*(self.event(i) for i in range(20)))
        p2=self.store.authenticate(self.store.identity('b','admin','admin'))
        self.store.create_asset(p2,{'hostname':'other','os':'Linux'})
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: Dispatcher(self.store,'a',self.broker).run(100),range(4)))
        state=self.counts()
        self.assertEqual(state['event']['done'],20)
        self.assertEqual(self.broker.count(),sum(c['done'] for c in state.values()))
        self.assertEqual(Dispatcher(self.store,'b').status()['counts']['audit']['pending'],1)
        with self.assertRaises(ValueError):
            JournalBroker(self.root/'broker.sqlite','b')
        with self.assertRaises(Problem):
            Dispatcher(self.store,'a',JournalBroker(self.root/'new.sqlite','a'))
        with self.assertRaises(ValueError):
            JournalBroker(self.root/'core.sqlite','a')

    def test_outbox_expired_final_lease_and_bad_receipt(self):
        self.ingest(self.event())
        claim=self.dispatcher.claim()
        with self.store.tx() as db:
            db.execute('UPDATE delivery_queue SET attempts=?,lease_until=0 WHERE lease=?',(MAX_ATTEMPTS,claim['lease']))
        with patch.object(self.broker,'publish',return_value='bad-receipt'):
            self.dispatcher.run()
        self.assertEqual(len(self.dispatcher.status()['dead_letters']),1)
        self.assertEqual(sum(c['done'] for c in self.counts().values()),0)

    def test_outbox_real_broker_unavailable_and_replaced(self):
        self.ingest(self.event())
        original=self.root/'broker.sqlite'
        saved=self.root/'saved.sqlite'
        original.rename(saved)
        self.assertGreater(self.dispatcher.run()['failed'],0)
        self.assertFalse(original.exists())
        replacement=JournalBroker(original,'a')
        with self.store.tx() as db:
            db.execute("UPDATE delivery_queue SET due=0 WHERE state='retry'")
        self.assertGreater(self.dispatcher.run()['failed'],0)
        self.assertEqual(replacement.count(),0)
        original.unlink()
        saved.rename(original)
        with self.store.tx() as db:
            db.execute("UPDATE delivery_queue SET due=0 WHERE state='retry'")
        self.assertGreater(self.dispatcher.run()['delivered'],0)
        self.assertEqual(self.counts()['event']['done'],1)

    def test_outbox_process_exit_after_broker_commit(self):
        self.ingest(self.event())
        program = """
import os,sys
from bastion.core import Store
from bastion.outbox import Dispatcher,JournalBroker
worker=Dispatcher(Store(sys.argv[1]),'a',JournalBroker(sys.argv[2],'a'))
claim=worker.claim()
worker.broker.publish(worker.message(claim))
os._exit(17)
"""
        result=subprocess.run([sys.executable,'-c',program,str(self.root/'core.sqlite'),str(self.root/'broker.sqlite')],
                              timeout=15,check=False)
        self.assertEqual(result.returncode,17)
        self.assertEqual(self.broker.count(),1)
        with self.store.tx() as db:
            db.execute("UPDATE delivery_queue SET lease_until=0 WHERE state='leased'")
        self.assertGreater(self.dispatcher.run()['delivered'],0)
        self.assertEqual(self.broker.count(),sum(c['done'] for c in self.counts().values()))

    def test_outbox_http_authorization_and_redaction(self):
        import http.client
        import threading
        from bastion.server import Server
        token=self.store.identity('a','audit','auditor')
        collector=self.store.identity('a','collector','collector')
        self.ingest(self.event())
        with Server(('127.0.0.1',0),self.store) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            def call(key):
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                try:
                    conn.request('GET','/api/v1/telemetry/outbox',headers={'Authorization':'Bearer '+key})
                    response=conn.getresponse()
                    return response.status,json.loads(response.read())
                finally:
                    conn.close()
            try:
                self.assertEqual(call(collector)[0],403)
                status,body=call(token)
                self.assertEqual(status,200)
                self.assertEqual(body['tenant'],'a')
                self.assertNotIn('payload',json.dumps(body))
                self.assertNotIn('receipt',json.dumps(body))
            finally:
                server.shutdown();thread.join()
