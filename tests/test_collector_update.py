import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from bastion.collector import Collector
from bastion.collector_spool import private_key_file,process_lock,SpoolError
try:
    from bastion.collector_update import sign,stage,activate
    from tools.collector_entry import verify_release,pointer_file
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey=None


@unittest.skipUnless(Ed25519PrivateKey,'Install requirements-oidc.txt')
class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Windows TEMP may use DOS short names; stage/activate canonicalize the trusted root.
        self.root=Path(self.temp.name).resolve(strict=True)
        self.deploy=self.root/'deployment'
        key=Ed25519PrivateKey.generate()
        self.private=self.root/'private.pem';self.public=self.root/'public.pem'
        self.private.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
        self.public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                              serialization.PublicFormat.SubjectPublicKeyInfo))
        token=self.root/'token.txt';token.write_text('not-a-secret-qa',encoding='utf-8')
        spoolkey=self.root/'spool-key.txt';private_key_file(spoolkey)
        self.config={'url':'http://127.0.0.1:1','source_id':'s','asset_id':'a','token_file':str(token),
                     'spool':str(self.root/'spool.sqlite3'),'spool_key_file':str(spoolkey)}
        self.collector=Collector(self.config);self.collector.sample()
        self.config_path=self.root/'config.json';self.config_path.write_text(json.dumps(self.config),encoding='utf-8')

    def package(self,version='0.11.0',extra=None):
        archive=self.root/(version+'.zip')
        with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:
            for p in Path('bastion').glob('*.py'):
                if p.name=='__init__.py':
                    z.writestr('Bastion-Grid/bastion/__init__.py','__version__ = '+repr(version))
                else:
                    z.write(p,'Bastion-Grid/'+p.as_posix())
            z.write('tools/collector_entry.py','Bastion-Grid/tools/collector_entry.py')
            if extra:
                for name,contents in extra:
                    z.writestr(name,contents)
        return archive

    def signed(self,version='0.11.0'):
        archive=self.package(version)
        envelope=self.root/(version+'.json')
        sign(archive,self.private,envelope)
        return archive,envelope

    def test_signed_update_activate_rollback_preserves_spool(self):
        for version in ('0.11.0','0.11.1'):
            archive,envelope=self.signed(version)
            stage(self.deploy,archive,envelope,self.public)
        before=Path(self.config['spool']).read_bytes()
        self.assertEqual(activate(self.deploy,self.config,self.public,'0.11.0')['current'],'0.11.0')
        self.assertEqual(activate(self.deploy,self.config,self.public,'0.11.1')['previous'],'0.11.0')
        with self.assertRaises(ValueError):
            activate(self.deploy,self.config,self.public,'0.11.0')
        self.assertEqual(activate(self.deploy,self.config,self.public,rollback=True)['current'],'0.11.0')
        self.assertEqual(Path(self.config['spool']).read_bytes(),before)
        self.assertEqual(self.collector.verify_spool()['verified'],1)

    def test_update_rejects_tampered_archive_and_signature(self):
        archive,envelope=self.signed()
        raw=json.loads(envelope.read_text())
        raw['manifest']['version']='0.11.9'
        fake=self.root/'fake.json';fake.write_text(json.dumps(raw),encoding='utf-8')
        with self.assertRaises(ValueError):
            stage(self.deploy,archive,fake,self.public)
        with archive.open('ab') as stream:
            stream.write(b'extra')
        with self.assertRaises(ValueError):
            stage(self.deploy,archive,envelope,self.public)
        self.assertFalse((self.deploy/'versions'/'0.11.0').exists())

    def test_update_rejects_traversal_and_symlink(self):
        for i,extra in enumerate([
            [('Bastion-Grid/../escaped.txt','bad')],
            [('Bastion-Grid/Bastion/evil.py','x'),('Bastion-Grid/bastion/Evil.py','y')],
            [('Bastion-Grid/CON','bad')],
        ]):
            archive=self.package(f'0.11.{i+2}',extra)
            with self.assertRaises(ValueError):
                sign(archive,self.private,self.root/'refuse.json')
        archive=self.package('0.11.8')
        with zipfile.ZipFile(archive,'a') as z:
            link=zipfile.ZipInfo('Bastion-Grid/link');link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
            z.writestr(link,'../escape')
        with self.assertRaises(ValueError):
            sign(archive,self.private,self.root/'refuse.json')

    def test_update_rejects_active_spool_and_modified_release(self):
        archive,envelope=self.signed()
        stage(self.deploy,archive,envelope,self.public)
        with process_lock(self.config['spool']):
            with self.assertRaises(SpoolError):
                activate(self.deploy,self.config,self.public,'0.11.0')
        target=self.deploy/'versions'/'0.11.0'
        (target/'bastion'/'collector.py').write_text('modified',encoding='utf-8')
        with self.assertRaises(ValueError):
            activate(self.deploy,self.config,self.public,'0.11.0')
        self.assertFalse((self.deploy/'current.json').exists())

    def test_update_launch_verifies_signed_active_version(self):
        archive,envelope=self.signed('0.11.3')
        stage(self.deploy,archive,envelope,self.public)
        activate(self.deploy,self.config,self.public,'0.11.3')
        command=[sys.executable,'-I','-B',str(Path('tools/collector_entry.py').resolve()),
                 '--config',str(self.config_path),'--deployment',str(self.deploy),'--public-key',str(self.public),'--interval','5']
        p=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        state=Path(self.config['spool']+'.runtime.json')
        try:
            for _ in range(150):
                if p.poll() is not None:
                    self.fail('launcher exited early')
                if state.exists() and json.loads(state.read_text())['state']=='running':
                    break
                time.sleep(.05)
            else:
                self.fail('launcher did not start')
            self.assertEqual(json.loads(state.read_text())['version'],'0.11.3')
        finally:
            p.terminate();p.communicate(timeout=15)
        self.assertGreaterEqual(self.collector.verify_spool()['verified'],1)
        target=self.deploy/'versions'/'0.11.3'
        verify_release(target,self.public,'0.11.3')
        (target/'bastion'/'untrusted.py').write_text('invalid',encoding='utf-8')
        result=subprocess.run(command,capture_output=True,timeout=15)
        self.assertNotEqual(result.returncode,0)
