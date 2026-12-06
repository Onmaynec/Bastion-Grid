import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from bastion.collector import Collector,CollectorError,config_file,transport
from bastion.collector_runtime import doctor,run_loop
from bastion.collector_spool import SpoolError,decode_event,migrate_spool,private_key_file,process_lock


try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    AESGCM=None


@unittest.skipUnless(AESGCM,'Install requirements-oidc.txt')
class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.token=self.root/'token.txt'
        self.token.write_text('qa-credential',encoding='utf-8')
        self.key=self.root/'spool-key.txt'
        private_key_file(self.key)
        self.path=self.root/'spool.sqlite3'
        self.raw={'url':'http://127.0.0.1:1','source_id':'sensitive-source-qa',
                  'asset_id':'sensitive-asset-qa','token_file':str(self.token),'spool':str(self.path)}
        self.encrypted=self.raw | {'spool_key_file':str(self.key)}

    def rows(self,collector):
        with collector.db() as db:
            return [(dict(r),decode_event(r['body'],r['size'],r['seq'],collector.config,collector.cipher))
                    for r in db.execute('SELECT * FROM queue ORDER BY seq')]

    def test_encrypted_spool_restart_and_ack(self):
        c=Collector(self.encrypted)
        self.assertTrue(c.sample())
        entry=self.rows(c)[0]
        self.assertIsInstance(entry[0]['body'],bytes)
        self.assertTrue(c.status()['encrypted'])
        data=self.path.read_bytes()
        self.assertNotIn(b'sensitive-asset-qa',data)
        self.assertNotIn(b'endpoint_heartbeat',data)
        self.assertNotIn(self.key.read_bytes().strip(),data)
        reopened=Collector(self.encrypted)
        self.assertEqual(self.rows(reopened),[entry])
        def ack(config,event):
            self.assertEqual(entry[1],event)
            return 200,{'durable':True,'accepted':[],'duplicates':[1]},None
        self.assertEqual(reopened.flush(send=ack),1)
        self.assertEqual(reopened.status()['queued'],0)

    def test_encrypted_wrong_key_and_tamper_fail_closed(self):
        c=Collector(self.encrypted);c.sample();c.sample()
        wrong=self.root/'wrong.txt';private_key_file(wrong)
        with self.assertRaises(SpoolError):
            Collector(self.encrypted|{'spool_key_file':str(wrong)})
        with self.assertRaises(CollectorError):
            Collector(self.raw)
        # Copy valid ciphertext to a different sequence: AAD prevents row substitution.
        with c.db() as db:
            first=db.execute('SELECT body FROM queue ORDER BY seq').fetchone()[0]
            db.execute('UPDATE queue SET body=? WHERE seq=(SELECT MAX(seq) FROM queue)',(first,))
        with self.assertRaises(SpoolError):
            c.verify_spool()
        self.assertEqual(c.status()['queued'],2)
        self.assertFalse(doctor(self.encrypted)['ok'])

    def test_spool_migration_preserves_sequence_event_and_retry(self):
        legacy=Collector(self.raw);legacy.sample();legacy.sample();legacy.sample()
        legacy.flush(limit=1,send=lambda *_:(200,{'durable':True,'accepted':[1],'duplicates':[]},None))
        legacy.flush(limit=1,send=lambda *_:(403,{},None))
        before=self.rows(legacy);counters=legacy.status()['counters']
        with process_lock(self.path):
            self.assertEqual(migrate_spool(self.encrypted),{'schema':2,'migrated_events':2})
        c=Collector(self.encrypted)
        after=self.rows(c)
        self.assertEqual([r[1] for r in before],[r[1] for r in after])
        self.assertEqual([{k:v for k,v in x[0].items() if k!='body'} for x in before],
                         [{k:v for k,v in x[0].items() if k!='body'} for x in after])
        self.assertEqual(c.status()['counters'],counters)
        self.assertEqual(c.status()['blocked'],1)
        c.sample()
        self.assertEqual(self.rows(c)[-1][0]['seq'],4)
        self.assertNotIn(b'endpoint_heartbeat',self.path.read_bytes())

    def test_spool_migration_failure_preserves_original(self):
        c=Collector(self.raw);c.sample()
        before=self.path.read_bytes()
        with process_lock(self.path):
            with patch('bastion.collector_spool.os.replace',side_effect=OSError('interrupted')):
                with self.assertRaises(OSError):
                    migrate_spool(self.encrypted)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(Collector(self.raw).status()['queued'],1)
        self.assertEqual(list(self.path.parent.glob('*.encrypted-*.sqlite3')),[])

    def test_spool_key_permission_and_config_collisions(self):
        with self.assertRaises(FileExistsError):
            private_key_file(self.key)
        config=self.root/'config.json'
        for alias in (self.path,Path(str(self.path)+'.runtime.json')):
            config.write_text(json.dumps(self.raw|{'spool_key_file':str(alias)}),encoding='utf-8')
            with self.assertRaises(CollectorError):
                config_file(config)
        if os.name!='nt':
            self.key.chmod(0o644)
            with self.assertRaises(SpoolError):
                Collector(self.encrypted)

    def test_spool_process_lock_released_after_crash(self):
        program="from bastion.collector_spool import process_lock; import sys,time\nwith process_lock(sys.argv[1]):\n print('locked',flush=True); time.sleep(60)"
        process=subprocess.Popen([sys.executable,'-c',program,str(self.path)],stdout=subprocess.PIPE,text=True)
        try:
            self.assertEqual(process.stdout.readline().strip(),'locked')
            with self.assertRaises(SpoolError):
                with process_lock(self.path):
                    self.fail('second process acquired lock')
        finally:
            process.kill();process.wait(timeout=15);process.stdout.close()
        with process_lock(self.path):
            pass

    def test_collector_runtime_stop_and_recovery(self):
        stop=threading.Event();ready=threading.Event();results=[]
        thread=threading.Thread(target=lambda:results.append(run_loop(self.encrypted,stop,5,ready=ready.set,
                                                                      require_encrypted=True)))
        thread.start()
        try:
            self.assertTrue(ready.wait(10))
            for _ in range(100):
                info=doctor(self.encrypted)
                if info['runtime'] and info['runtime'].get('cycles',0)>=1:
                    break
                time.sleep(.05)
            self.assertTrue(info['active_runtime'])
            self.assertEqual(info['runtime']['state'],'running')
            self.assertGreaterEqual(info['runtime']['queued'],1)
            self.assertNotIn('qa-credential',json.dumps(info))
        finally:
            stop.set();thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results,[0])
        result=doctor(self.encrypted)
        self.assertTrue(result['ok'])
        self.assertFalse(result['active_runtime'])
        self.assertEqual(result['runtime']['state'],'stopped')
        self.assertGreaterEqual(result['integrity']['verified'],1)

    def test_collector_missing_credentials_retry_and_no_data_loss(self):
        c=Collector(self.encrypted);c.sample()
        self.token.unlink()
        self.assertEqual(c.flush(),0)
        self.assertEqual(c.status()['queued'],1)
        self.assertEqual(c.status()['head']['code'],503)
        self.assertFalse(doctor(self.encrypted)['ok'])
        self.token.write_text('new-token',encoding='utf-8')
        self.assertTrue(doctor(self.encrypted)['ok'])

    def test_runtime_does_not_start_unencrypted(self):
        with self.assertRaises(CollectorError):
            run_loop(self.raw,threading.Event(),require_encrypted=True)
        self.assertFalse(self.path.exists())

    def test_collector_corrupt_spool_is_not_recreated(self):
        self.path.write_bytes(b'not SQLite')
        with self.assertRaises(sqlite3.DatabaseError):
            Collector(self.encrypted)
        self.assertEqual(self.path.read_bytes(),b'not SQLite')
        self.assertFalse(doctor(self.encrypted)['ok'])
