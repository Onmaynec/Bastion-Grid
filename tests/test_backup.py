import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from bastion.backup import backup_file
from bastion.core import Store, verify


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'source.sqlite3'
        self.target = Path(self.tmp.name)/'backup.sqlite3'

    def legacy(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(Path('bastion/schema.sql').read_text(encoding='utf-8'))

    def cli(self, source, destination, env=None):
        return subprocess.run([sys.executable, '-m', 'bastion', '--db', str(source),
                               'backup', str(destination)], capture_output=True, text=True,
                              encoding='utf-8', errors='replace', env=env)

    def test_cli_backup_legacy_without_migrating_source(self):
        self.legacy()
        result = self.cli(self.path, self.target)
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in (self.path, self.target):
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0], 1)
        self.assertIsNotNone(Store(self.target).migration_backup)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0], 1)

    def test_cli_backup_utf8_on_legacy_console_encoding(self):
        self.legacy()
        result = self.cli(self.path,self.target,env=os.environ | {'PYTHONIOENCODING':'cp1252'})
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('Снимок создан',result.stdout)
        self.assertTrue(self.target.is_file())

    def test_cli_backup_does_not_create_missing_database(self):
        self.assertNotEqual(self.cli(self.path, self.target).returncode, 0)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.target.exists())

    def test_backup_refuses_existing_destination(self):
        self.legacy()
        self.target.write_bytes(b'protected')
        self.assertNotEqual(self.cli(self.path, self.target).returncode, 0)
        self.assertEqual(self.target.read_bytes(), b'protected')
        self.assertNotEqual(self.cli(self.path, self.path).returncode, 0)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('PRAGMA quick_check').fetchone()[0], 'ok')

    def test_failed_snapshot_cleans_partial_file(self):
        self.path.write_bytes(b'not a SQLite database')
        with self.assertRaises(sqlite3.DatabaseError):
            backup_file(self.path, self.target)
        self.assertFalse(self.target.exists())

    def test_migration_aborts_if_snapshot_fails(self):
        self.legacy()
        with patch('bastion.migrations.snapshot', side_effect=OSError('injected failure')):
            with self.assertRaises(OSError):
                Store(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0], 1)
            self.assertNotIn('id', [row[1] for row in db.execute('PRAGMA table_info(identities)')])
        self.assertIsNotNone(Store(self.path).migration_backup)

    def test_live_wal_backup_preserves_posture_and_evidence(self):
        store = Store(self.path)
        key = store.identity('lab', 'operator', 'admin')
        admin = store.authenticate(key)
        analyst = store.authenticate(store.identity('lab','analyst','analyst'))
        lead = store.authenticate(store.identity('lab','lead','lead'))
        asset = store.create_asset(admin, {'hostname':'synthetic', 'os':'Linux'})
        rule = store.rule(admin, {'name':'test','field':'outcome','operator':'eq','value':'failure','severity':'high'})
        store.publish(lead,rule['id'],rule['version'])
        store.ingest(admin,{'events':[{'event_id':'e1','source_id':'fixture','asset_id':asset['id'],
            'event_time':'2026-11-14T00:00:00Z','schema_version':1,'attributes':{'outcome':'failure'}}]})
        store.process()
        alert = store.list(admin,'alerts')[0]
        case = store.create_case(analyst, {'title':'Synthetic case','owner':'analyst','alert_id':alert['id']}, 'test')
        store.evidence(analyst, {'case_id':case['id'],'name':'fixture','content':'Synthetic data'})
        payload={'source':'fixture','observed_at':'2026-11-14T00:00:00Z','findings':[{'external_id':'v1',
            'asset_id':asset['id'],'title':'synthetic','component':'sample','component_version':'1',
            'vulnerability_id':'LAB-001','severity':'high'}]}
        store.posture.ingest(admin,payload)
        bundle=store.export(admin)
        findings=store.posture.list(admin)
        # Keep a live WAL connection open while the CLI takes the snapshot.
        with store.connect() as db:
            db.execute('BEGIN')
            db.execute('SELECT COUNT(*) FROM objects').fetchone()
            result = self.cli(self.path,self.target)
            self.assertEqual(result.returncode,0,result.stderr)
            db.rollback()
        restored=Store(self.target)
        principal=restored.authenticate(key)
        self.assertEqual(restored.export(principal),bundle)
        self.assertTrue(verify(restored.export(principal),bundle['checkpoint'])['valid'])
        self.assertEqual(restored.posture.list(principal),findings)
        self.assertEqual(restored.posture.ingest(principal,payload)['duplicates'],
                         [findings['items'][0]['id']])
        self.assertIsNone(restored.migration_backup)
