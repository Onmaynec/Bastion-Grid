"""Native service integration on disposable CI hosts only.

Creates a uniquely named temporary SCM/systemd service, exercises a real process
crash with offline queue, verifies recovery and graceful stop, then removes it.
No remote deployment, no real credentials, no persistent user-system changes.
"""
import json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from bastion.collector import Collector,config_file
from bastion.collector_spool import private_key_file


def wait_until(predicate,label,timeout=60):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        result=predicate()
        if result:
            return result
        time.sleep(.2)
    raise RuntimeError('Timeout: '+label)


def main():
    suffix=uuid.uuid4().hex[:12]
    windows=os.name=='nt'
    base=Path(os.environ['ProgramData']) if windows else Path(os.environ.get('RUNNER_TEMP',tempfile.gettempdir()))
    root=base/('BastionGridQA-'+suffix)
    root.mkdir()
    name='BastionGridCollector-'+suffix if windows else 'bastion-collector-qa-'+suffix
    app=root/'app';data=root/'data'
    data.mkdir()
    shutil.copytree(Path('bastion').resolve(),app/'bastion',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    (app/'tools').mkdir()
    launcher=app/'tools'/'collector_entry.py'
    shutil.copy2('tools/collector_entry.py',launcher)
    accept=threading.Event()
    seen=[];delivered=set()
    guard=threading.Lock()

    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self,*_):
            pass
        def do_POST(self):
            event=json.loads(self.rfile.read(int(self.headers['Content-Length'])))['events'][0]
            with guard:
                seen.append(event['event_id'])
                if accept.is_set():
                    duplicate=event['event_id'] in delivered
                    delivered.add(event['event_id'])
                    status=200
                    response={'durable':True,'accepted':[] if duplicate else [len(delivered)],
                              'duplicates':[len(delivered)] if duplicate else []}
                else:
                    status=503;response={'error_code':'offline_fixture'}
            encoded=json.dumps(response).encode()
            self.send_response(status);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(encoded)));self.end_headers();self.wfile.write(encoded)

    server=ThreadingHTTPServer(('127.0.0.1',0),Endpoint)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    (data/'token.txt').write_text('qa-only',encoding='utf-8')
    private_key_file(data/'spool-key.txt')
    raw={'url':f'http://127.0.0.1:{server.server_port}','source_id':'service-qa','asset_id':'qa-only-asset',
         'token_file':'token.txt','spool':'spool.sqlite3','spool_key_file':'spool-key.txt'}
    config=data/'config.json';config.write_text(json.dumps(raw),encoding='utf-8')
    cfg=config_file(config)
    state_path=Path(cfg['spool']+'.runtime.json')
    installed=False

    def read_state():
        try:
            return json.loads(state_path.read_text(encoding='utf-8'))
        except (OSError,ValueError):
            return {}

    def wait_state(state,old_pid=None,min_cycles=0):
        def predicate():
            info=read_state()
            return info if info.get('state')==state and info.get('pid')!=old_pid and info.get('cycles',-1)>=min_cycles else None
        try:
            return wait_until(predicate,state)
        except RuntimeError:
            print('Last sanitized runtime state:',read_state(),flush=True)
            if windows:
                from tools.collector_service_windows import sc
                sc('query',name,check=False)
            else:
                subprocess.run(['sudo','-n','journalctl','-u',name,'--no-pager','-n','25'],check=False,timeout=15)
            raise

    def start_systemd():
        import getpass
        # This is a transient unit, under the unprivileged CI account.
        subprocess.run(['sudo','-n','systemd-run','--unit='+name,'--collect',
                        '--property=Type=exec','--property=User='+getpass.getuser(),
                        '--property=Restart=on-failure','--property=RestartSec=1s',
                        '--property=NoNewPrivileges=yes','--property=ProtectSystem=strict',
                        '--property=ReadWritePaths='+str(data),'--property=TimeoutStopSec=35s',
                        sys.executable,'-I','-B',str(launcher),'--config',str(config),'--interval','5'],
                       check=True,timeout=30)

    try:
        if windows:
            from tools.collector_service_windows import install,sc,state
            # Test-only ACL for the low-privileged LocalService identity.
            subprocess.run(['icacls',str(root),'/grant','*S-1-5-19:(OI)(CI)RX','/T','/Q'],check=True,timeout=30)
            subprocess.run(['icacls',str(data),'/grant','*S-1-5-19:(OI)(CI)M','/T','/Q'],check=True,timeout=30)
            install(name,sys.executable,launcher,config,5)
            installed=True
            sc('start',name)
        else:
            start_systemd()
            installed=True
        first=wait_state('running',min_cycles=1)
        assert first.get('queued',0)>=1,first
        with guard:
            assert seen
            first_id=seen[0]
        # Actual termination of the isolated QA service process; no local ACK was granted.
        if windows:
            subprocess.run(['taskkill','/PID',str(first['pid']),'/F'],check=True,timeout=15)
        else:
            os.kill(first['pid'],signal.SIGKILL)
        recovered=wait_state('running',old_pid=first['pid'],min_cycles=1)
        assert recovered.get('queued',0)>=1,recovered
        accept.set()
        def received_original():
            with guard:
                return first_id in delivered
        wait_until(received_original,'original event delivered after crash')
        if windows:
            sc('stop',name)
        else:
            subprocess.run(['sudo','-n','systemctl','stop',name],check=True,timeout=45)
        wait_state('stopped')
        if windows:
            wait_until(lambda:state(name)==1,'SCM STOPPED')
        c=Collector(cfg)
        assert c.verify_spool()['encrypted']
        assert c.status()['counters'].get('accepted',0)+c.status()['counters'].get('duplicates',0)>=1
        assert b'qa-only-asset' not in Path(cfg['spool']).read_bytes()
        print(('SCM' if windows else 'systemd')+': native start, crash restart, durable encrypted replay, graceful stop — PASS',flush=True)
    finally:
        if installed:
            if windows:
                from tools.collector_service_windows import sc,state
                try:
                    if state(name)!=1:
                        sc('stop',name,check=False)
                        wait_until(lambda:state(name)==1,'cleanup stopped',35)
                finally:
                    sc('delete',name,check=False)
            else:
                subprocess.run(['sudo','-n','systemctl','stop',name],check=False,timeout=45)
        server.shutdown();server.server_close();thread.join()
        shutil.rmtree(root,ignore_errors=True)


if __name__=='__main__':
    main()
