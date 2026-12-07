import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from bastion import evidence_vault as vault
from bastion.core import ZERO, Problem, canonical, digest, evidence_checkpoint, verify
import test_core

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    CRYPTO = True
except ImportError:
    CRYPTO = False


def write_keys(directory, name='signer'):
    key = Ed25519PrivateKey.generate()
    private = directory / (name+'.pem')
    public = directory / (name+'.pub.pem')
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    private.chmod(0o600)
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo))
    return private, public


def rehash(bundle):
    """Simulate a privileged source rewriting an internally consistent history."""
    objects = {obj['id']: obj for obj in bundle['evidence']}
    previous = ZERO
    for entry in bundle['audit']:
        body = entry['body']
        if body['action'] == 'evidence.acquired':
            body['details']['body_sha256'] = digest(objects[body['resource']])
        entry['prev_hash'] = previous
        previous = entry['hash'] = hashlib.sha256((previous+canonical(body)).encode()).hexdigest()
    bundle['checkpoint'] = evidence_checkpoint(bundle['tenant_id'], bundle['audit'])
    return bundle


@unittest.skipUnless(CRYPTO, 'Установите requirements-oidc.txt')
class EvidenceVaultTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_core.CoreTests('test_evidence_export_and_offline_verifier')
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.root = Path(self.fixture.tmp.name)
        self.independent = self.root / 'custodian'
        self.independent.mkdir()
        self.storage = self.independent / 'vault'
        self.storage.mkdir()
        self.private, self.public = write_keys(self.independent)
        self.bundle = self.fixture.bundle()
        self.source = self.root / 'export.json'
        self.save(self.bundle)

    def save(self, bundle):
        self.source.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding='utf-8')
        self.source_sha = digest(bundle)

    def seal(self, previous=ZERO):
        return vault.seal(self.storage, self.source, 'a', self.private, previous, self.source_sha)

    def check(self, head):
        return vault.verify_vault(self.storage, 'a', self.public, head)

    def fail(self, fn, code):
        with self.assertRaises(Problem) as e:
            fn()
        self.assertEqual(e.exception.code, code)

    def entry(self, ordinal=1):
        path = self.storage / f'{ordinal:08d}.json'
        return path, json.loads(path.read_text(encoding='utf-8'))

    def replace(self, path, raw):
        if os.name != 'nt':
            path.chmod(0o600)
        path.write_bytes(raw)

    def later(self):
        f = self.fixture
        f.s.create_asset(f.admin, {'hostname': 'later', 'os': 'Linux'})
        return f.s.export(f.p['auditor'])

    def test_vault_signed_copy_and_cli_without_database(self):
        unused_db = self.root / 'seal-must-not-create.sqlite'
        sealed = subprocess.run([sys.executable, '-m', 'bastion', '--db', str(unused_db),
                                 'evidence-vault', 'seal', '--tenant', 'a', '--vault', str(self.storage),
                                 '--bundle', str(self.source), '--private-key', str(self.private),
                                 '--previous', ZERO, '--bundle-sha256', self.source_sha],
                                text=True, capture_output=True)
        self.assertEqual(sealed.returncode, 0, sealed.stderr+sealed.stdout)
        self.assertFalse(unused_db.exists())
        result = json.loads(sealed.stdout)
        self.assertTrue(result['valid'])
        self.assertEqual(result['evidence_count'], 1)
        self.assertEqual(result['key_id'], vault.key_id(vault.public_key(self.public)))
        independent_copy = self.root / 'review-copy'
        shutil.copytree(self.storage, independent_copy)
        isolated = self.root / 'reviewer'
        isolated.mkdir()
        public = isolated / 'trusted.pub.pem'
        shutil.copyfile(self.public, public)
        db = isolated / 'never-created.sqlite'
        # Verification may run in a plain installation, with no BASTION account,
        # DB connection, source export or private key.
        env = os.environ | {'PYTHONPATH': str(Path(__file__).resolve().parents[1])}
        cmd = [sys.executable, '-m', 'bastion', '--db', str(db), '--storage', 'postgresql',
               'evidence-vault', 'verify', '--vault', str(independent_copy), '--tenant', 'a',
               '--public-key', str(public), '--head', result['head']]
        run = subprocess.run(cmd, cwd=isolated, env=env, text=True, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stderr+run.stdout)
        self.assertEqual(json.loads(run.stdout), result)
        self.assertFalse(db.exists())
        self.assertFalse(result['physical_worm'])
        self.assertFalse(result['trusted_timestamp'])

    def test_vault_append_idempotency_holds_and_tenant_sequence_gaps(self):
        first = self.seal()
        self.assertTrue(self.seal(first['head'])['duplicate'])
        self.fail(self.seal, 'vault_head_mismatch')
        f = self.fixture
        f.s.create_asset(f.p['other'], {'hostname': 'other', 'os': 'Linux'})
        f.s.retention.hold(f.admin, 'tenant', '*', active=True, version=0, reason='Сохранить')
        f.s.evidence(f.p['analyst'], {'case_id': self.bundle['evidence'][0]['case_id'],
                                     'name': 'log2', 'content': 'Событие'})
        second_bundle = f.s.export(f.p['auditor'])
        self.save(second_bundle)
        second = self.seal(first['head'])
        self.assertEqual(second['retention_active_holds'], 1)
        self.assertEqual(second['evidence_count'], 2)
        self.assertEqual(second['ordinal'], 2)
        self.assertGreater(second['last_sequence']-first['last_sequence'],
                           second['audit_count']-first['audit_count'])
        self.fail(lambda: self.check(first['head']), 'vault_head_mismatch')
        f.s.retention.hold(f.admin, 'tenant', '*', active=False, version=1, reason='Разрешено')
        self.save(f.s.export(f.p['auditor']))
        third = self.seal(second['head'])
        self.assertEqual(third['retention_active_holds'], 0)
        self.assertTrue(third['evidence_legal_hold'])
        self.assertEqual(self.check(third['head']), third)

    def test_vault_rejects_rehashed_source_fork_and_rollback(self):
        first = self.seal()
        later = self.later()
        changed = copy.deepcopy(later)
        changed['audit'][0]['body']['actor'] = 'rewritten'
        rehash(changed)
        self.assertTrue(verify(changed)['valid'])
        self.save(changed)
        self.fail(lambda: self.seal(first['head']), 'history_fork_or_rollback')
        self.save(later)
        second = self.seal(first['head'])
        self.save(self.bundle)
        self.fail(lambda: self.seal(second['head']), 'history_fork_or_rollback')
        self.assertEqual(self.check(second['head']), second)

    def test_vault_rejects_tampered_signature_and_metadata(self):
        first = self.seal()
        path, entry = self.entry()
        original = path.read_bytes()
        for change in ('signature', 'metadata', 'payload'):
            modified = copy.deepcopy(entry)
            if change == 'signature':
                s = modified['signature']
                modified['signature'] = ('A' if s[0]!='A' else 'B')+s[1:]
            elif change == 'metadata':
                modified['manifest']['audit_count'] += 1
            else:
                modified['bundle']['evidence'][0]['content_base64'] = 'eA=='
            self.replace(path, canonical(modified).encode())
            with self.assertRaises(Problem):
                self.check(first['head'])
        self.replace(path, original)
        self.assertTrue(self.check(first['head'])['valid'])

    def test_vault_detects_intermediate_and_latest_deletion(self):
        first = self.seal()
        self.save(self.later())
        second = self.seal(first['head'])
        self.save(self.later())
        third = self.seal(second['head'])
        path, _ = self.entry(2)
        removed = self.root / 'middle.json'
        path.rename(removed)
        self.fail(lambda: self.check(third['head']), 'vault_chain_mismatch')
        removed.rename(path)
        path, _ = self.entry(3)
        path.rename(removed)
        self.fail(lambda: self.check(third['head']), 'vault_head_mismatch')
        self.fail(lambda: self.seal(third['head']), 'vault_head_mismatch')
        removed.rename(path)
        self.assertTrue(self.check(third['head'])['valid'])

    def test_vault_rejects_wrong_tenant_key_and_unpinned_head(self):
        first = self.seal()
        other_private, other_public = write_keys(self.independent, 'other')
        self.fail(lambda: vault.verify_vault(self.storage, 'b', self.public, first['head']),
                  'vault_chain_mismatch')
        self.fail(lambda: vault.verify_vault(self.storage, 'a', other_public, first['head']), 'untrusted_key')
        self.fail(lambda: vault.seal(self.storage, self.source, 'a', other_private, first['head'], self.source_sha), 'untrusted_key')
        self.fail(lambda: self.check(''), 'invalid_trust_anchor')
        self.fail(lambda: self.check(ZERO), 'vault_head_mismatch')

    def test_vault_rejects_unheld_and_forged_provenance(self):
        for field, value, code in [('legal_hold', False, 'legal_hold_violation'),
                                   ('created_by', 'forged', 'invalid_provenance'),
                                   ('case_id', 'unknown', 'invalid_provenance')]:
            changed = copy.deepcopy(self.bundle)
            changed['evidence'][0][field] = value
            rehash(changed)
            self.assertTrue(verify(changed)['valid'])
            self.save(changed)
            self.fail(self.seal, code)
        changed = copy.deepcopy(self.bundle)
        link = next(row for row in changed['audit'] if row['body']['action']=='case.evidence_linked')
        link['body']['action'] = 'case.changed'
        self.save(rehash(changed))
        self.assertTrue(verify(changed)['valid'])
        self.fail(self.seal, 'missing_case_link')
        self.assertEqual(list(self.storage.iterdir()), [])

    def test_vault_rejects_forged_retention_hold_history(self):
        f = self.fixture
        f.s.retention.hold(f.admin, 'tenant', '*', active=True, version=0, reason='Сохранить')
        f.s.retention.hold(f.admin, 'tenant', '*', active=False, version=1, reason='Разрешено')
        changed = f.s.export(f.p['auditor'])
        changed['audit'][-1]['body']['details']['version'] = 99
        self.save(rehash(changed))
        self.assertTrue(verify(changed)['valid'])
        self.fail(self.seal, 'invalid_hold_history')

    def test_vault_failed_publication_never_commits_partial(self):
        with patch('bastion.evidence_vault.os.link', side_effect=OSError('injected disk failure')):
            with self.assertRaises(OSError):
                self.seal()
        self.assertEqual(list(self.storage.iterdir()), [])
        (self.storage / '.pending-abandoned').write_bytes(b'partial')
        self.assertTrue(self.seal()['valid'])

    def test_vault_concurrent_writers_do_not_overwrite(self):
        first = self.seal()
        self.save(self.later())
        barrier = threading.Barrier(2)
        publish = vault.publish

        def race_publish(*args):
            barrier.wait(timeout=10)
            return publish(*args)

        def run():
            try:
                return self.seal(first['head'])
            except Problem as error:
                return error.code

        with patch('bastion.evidence_vault.publish', side_effect=race_publish):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: run(), range(2)))
        self.assertEqual(results.count('vault_write_conflict'), 1)
        winner = next(x for x in results if isinstance(x, dict))
        self.assertEqual(self.check(winner['head']), winner)
        self.assertEqual(len(list(self.storage.glob('*.json'))), 2)

    def test_vault_recover_receipt_only_one_extension_matching_bundle(self):
        first = self.seal()
        later = self.later()
        self.save(later)
        second = self.seal(first['head'])
        expected_bundle = digest(later)
        recovered = vault.recover_vault(self.storage, 'a', self.public, first['head'], expected_bundle)
        self.assertEqual(recovered['head'], second['head'])
        self.assertTrue(recovered['recovered'])
        cli = subprocess.run([sys.executable, '-m', 'bastion', 'evidence-vault', 'recover',
                              '--tenant', 'a', '--vault', str(self.storage), '--public-key', str(self.public),
                              '--previous', first['head'], '--bundle-sha256', expected_bundle],
                             text=True, capture_output=True)
        self.assertEqual(cli.returncode, 0, cli.stderr+cli.stdout)
        self.assertEqual(json.loads(cli.stdout), recovered)
        for previous, sha in [(first['head'], ZERO), (ZERO, expected_bundle),
                              (second['head'], expected_bundle)]:
            self.fail(lambda: vault.recover_vault(self.storage, 'a', self.public, previous, sha),
                      'vault_recovery_mismatch')

    def test_vault_limits_noncanonical_and_duplicate_json(self):
        with patch('bastion.evidence_vault.MAX_BUNDLE', 10):
            self.fail(self.seal, 'vault_limit')
        with patch('bastion.evidence_vault.MAX_TOTAL', 10):
            self.fail(self.seal, 'vault_limit')
        first = self.seal()
        path, entry = self.entry()
        canonical_raw = path.read_bytes()
        self.replace(path, json.dumps(entry, indent=2).encode())
        self.fail(lambda: self.check(first['head']), 'noncanonical_vault_entry')
        self.replace(path, canonical_raw)
        self.source.write_bytes(b'{"tenant_id":"a","tenant_id":"b"}')
        run = subprocess.run([sys.executable, '-m', 'bastion', 'evidence-vault', 'seal',
                              '--vault', str(self.storage), '--tenant', 'a', '--private-key', str(self.private),
                              '--bundle', str(self.source), '--previous', first['head'], '--bundle-sha256', self.source_sha],
                             text=True, capture_output=True)
        self.assertEqual(run.returncode, 1)
        self.assertFalse(json.loads(run.stdout)['valid'])
        self.assertNotIn('Traceback', run.stderr)

    def test_vault_empty_and_legacy_export_compatibility(self):
        self.fail(lambda: self.check(ZERO), 'empty_vault')
        legacy = copy.deepcopy(self.bundle)
        legacy['format'] = 'bastion-evidence-v1'
        legacy['checkpoint'] = legacy['audit'][-1]['hash']
        self.assertTrue(verify(legacy)['valid'])
        self.save(legacy)
        self.fail(self.seal, 'tenant_or_format_mismatch')
        self.assertEqual(list(self.storage.iterdir()), [])
        empty = self.fixture.s.export(self.fixture.p['other'])
        self.save(empty)
        result = vault.seal(self.storage, self.source, 'b', self.private, ZERO, self.source_sha)
        self.assertEqual(result['audit_count'], 0)
        self.assertEqual(result['last_sequence'], 0)
        self.assertEqual(vault.verify_vault(self.storage, 'b', self.public, result['head']), result)

    def test_vault_api_never_creates_directory_or_overwrites_existing_file(self):
        missing = self.independent / 'not-created'
        with self.assertRaises(OSError):
            vault.seal(missing, self.source, 'a', self.private, ZERO, self.source_sha)
        self.assertFalse(missing.exists())
        path = self.storage / '00000001.json'
        path.write_bytes(b'bad')
        with self.assertRaises(ValueError):
            self.seal()
        self.assertEqual(path.read_bytes(), b'bad')

    def test_vault_inspect_is_explicitly_unanchored(self):
        raw = vault.inspect_bundle(self.source, 'a')
        self.assertEqual(raw['bundle_sha256'], digest(self.bundle))
        self.assertEqual(raw['trust'], 'unanchored-source')
        self.assertNotIn('head', raw)
        run = subprocess.run([sys.executable, '-m', 'bastion', 'evidence-vault', 'inspect',
                              '--tenant', 'a', '--bundle', str(self.source)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr+run.stdout)
        self.assertEqual(json.loads(run.stdout), raw)
        self.assertEqual(list(self.storage.iterdir()), [])

    def test_vault_signed_manifest_must_match_material(self):
        first = self.seal()
        path, entry = self.entry()
        key = vault.private_key(self.private)
        entry['manifest']['evidence_count'] += 1
        import base64
        entry['signature'] = base64.b64encode(key.sign(vault.signed_bytes(entry['manifest']))).decode()
        self.replace(path, canonical(entry).encode())
        self.fail(lambda: self.check(vault.receipt(entry)), 'signed_checkpoint_mismatch')
        self.assertNotEqual(first['head'], vault.receipt(entry))

    def test_vault_rejects_non_ed25519_signing_and_trust_keys(self):
        from cryptography.hazmat.primitives.asymmetric import x25519
        key = x25519.X25519PrivateKey.generate()
        alternate = self.independent / 'x25519.pem'
        alternate_public = self.independent / 'x25519.pub.pem'
        alternate.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        alternate.chmod(0o600)
        alternate_public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                   serialization.PublicFormat.SubjectPublicKeyInfo))
        self.fail(lambda: vault.seal(self.storage, self.source, 'a', alternate, ZERO, self.source_sha), 'invalid_signing_key')
        first = self.seal()
        self.fail(lambda: vault.verify_vault(self.storage, 'a', alternate_public, first['head']),
                  'invalid_trust_key')

    def test_vault_refuses_unexpected_entry_and_symlink(self):
        first = self.seal()
        path = self.storage / 'extras.txt'
        path.write_text('unexpected', encoding='utf-8')
        self.fail(lambda: self.check(first['head']), 'invalid_vault_file')
        path.unlink()
        target, _ = self.entry()
        outside = self.root / 'outside.json'
        target.rename(outside)
        try:
            target.symlink_to(outside)
        except OSError:
            outside.rename(target)
            return  # Windows runners may not grant symlink creation privileges.
        self.fail(lambda: self.check(first['head']), 'invalid_vault_file')
        target.unlink()
        outside.rename(target)
        self.assertTrue(self.check(first['head'])['valid'])

    def test_vault_rejects_source_digest_mismatch_and_insecure_signing_key(self):
        self.fail(lambda: vault.seal(self.storage, self.source, 'a', self.private, ZERO, ZERO),
                  'source_bundle_mismatch')
        self.assertEqual(list(self.storage.iterdir()), [])
        if os.name != 'nt':
            self.private.chmod(0o644)
            self.fail(self.seal, 'insecure_signing_key_permissions')
            self.private.chmod(0o600)
        self.assertTrue(self.seal()['valid'])
