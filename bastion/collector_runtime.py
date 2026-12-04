"""Cooperative collector lifecycle, diagnostics and native service entry points."""
import json
import os
from pathlib import Path
import signal
import sqlite3
import threading
import time
from contextlib import closing
from . import __version__
from .collector import Collector, CollectorError, tls_opener
from .collector_spool import SpoolCipher, SpoolError, atomic_json, binding, decode_event, process_lock

STATES={'starting','running','stopping','stopped','failed'}


def runtime_path(config):
    return Path(config['spool']+'.runtime.json')


def read_runtime(config):
    try:
        with runtime_path(config).open('rb') as stream:
            value=json.loads(stream.read(16384))
        if not isinstance(value,dict) or value.get('state') not in STATES:
            return None
        result={'state':value['state']}
        for key in ('pid','updated_at','cycles','queued','blocked','last_code'):
            field=value.get(key)
            if type(field) in (int,float) and 0<=field<10**15:
                result[key]=field
        return result
    except (ValueError,OSError,TypeError):
        return None


def verify_readonly(config):
    path=Path(config['spool'])
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=3)) as db:
        db.execute('BEGIN')
        if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise SpoolError('Corrupt database')
        meta=dict(db.execute('SELECT key,value FROM metadata'))
        schema=meta.get('schema')
        if meta.get('binding')!=binding(config) or schema not in ('1','2'):
            raise SpoolError('Bad binding or schema')
        cipher=None
        if schema=='2':
            if not config.get('spool_key_file'):
                raise SpoolError('Key required')
            cipher=SpoolCipher(config['spool_key_file'],binding(config))
            cipher.verify_check(meta.get('key_check'))
        elif config.get('spool_key_file'):
            raise SpoolError('Migration required')
        count=0
        for seq,body,size in db.execute('SELECT seq,body,size FROM queue ORDER BY seq'):
            decode_event(body,size,seq,config,cipher)
            count+=1
        return {'schema':int(schema),'encrypted':bool(cipher),'verified':count}


def doctor(config):
    """No network and no payload or credential output. No spool initialization."""
    result={'ok':True,'configuration':'valid','credentials':'valid','spool':'unchecked',
            'active_runtime':False,'runtime':read_runtime(config)}
    try:
        if 'certificate' in config:
            tls_opener(config)  # Parsed local files only; no network.
        else:
            with Path(config['token_file']).open('r',encoding='utf-8') as stream:
                token=stream.read(4097).strip()
            if not token or len(token)>4096 or any(c.isspace() for c in token):
                raise ValueError('invalid credentials')
        if config.get('spool_key_file'):
            SpoolCipher(config['spool_key_file'],binding(config))
    except (ValueError,OSError):
        result.update(ok=False,credentials='invalid_or_unreadable')
    if not Path(config['spool']).exists():
        result.update(ok=False,spool='missing')
        return result
    try:
        with process_lock(config['spool']):
            try:
                result.update(spool='verified',integrity=verify_readonly(config))
            except (ValueError,OSError,sqlite3.Error):
                result.update(ok=False,spool='verification_failed')
    except (ValueError,OSError):
        result.update(spool='busy',active_runtime=True)
    return result


def run_loop(config,stop,interval=60,max_events=1000,max_bytes=4194304,
             *,ready=lambda:None,emit=lambda _:None,require_encrypted=False,startup_check=lambda:None):
    if type(interval) is not int or not 5<=interval<=3600:
        raise CollectorError('interval: 5–3600 секунд')
    if require_encrypted and not config.get('spool_key_file'):
        raise CollectorError('Служба требует schema 2 и отдельный spool key')
    with process_lock(config['spool']):
        startup_check()
        cycles=0
        def record(state,summary=None):
            row={'state':state,'pid':os.getpid(),'updated_at':time.time(),'cycles':cycles,'version':__version__}
            if summary:
                row.update(queued=summary['queued'],blocked=summary['blocked'],
                           last_code=(summary['head'] or {}).get('code'))
            atomic_json(runtime_path(config),row)
            emit(row)
        last=None
        try:
            record('starting')
            collector=Collector(config,max_events,max_bytes)
            collector.verify_spool()
            last=collector.status()
            record('running',last)
            ready()
            while not stop.is_set():
                collector.sample()
                collector.flush(stop=stop)
                last=collector.status()
                cycles+=1
                record('running',last)
                stop.wait(interval)
            record('stopping',last)
            record('stopped',last)
            return 0
        except Exception:
            # Log only a generic state; never truncate or delete the failed queue.
            try:
                record('failed',last)
            except OSError:
                pass
            return 1


def foreground(config,interval=60,max_events=1000,max_bytes=4194304,require_encrypted=False,startup_check=lambda:None):
    stop=threading.Event()
    previous={sig:signal.signal(sig,lambda *_:stop.set()) for sig in (signal.SIGINT,signal.SIGTERM)}
    try:
        return run_loop(config,stop,interval,max_events,max_bytes,
                        emit=lambda row:print(json.dumps(row,ensure_ascii=False),flush=True),
                        require_encrypted=require_encrypted,startup_check=startup_check)
    finally:
        for sig,handler in previous.items():
            signal.signal(sig,handler)


def windows_service(name,config,interval,max_events,max_bytes,startup_check=lambda:None):
    """SCM own-process service using standard Win32 APIs; no pywin32 dependency."""
    if os.name!='nt':
        raise CollectorError('Windows SCM недоступен на этой ОС')
    import ctypes as c
    from ctypes import wintypes as w
    if not isinstance(name,str) or not name or len(name)>80 or any(x not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_' for x in name):
        raise CollectorError('Некорректное имя службы')
    advapi=c.WinDLL('advapi32',use_last_error=True)
    HANDLER=c.WINFUNCTYPE(w.DWORD,w.DWORD,w.DWORD,w.LPVOID,w.LPVOID)
    MAIN=c.WINFUNCTYPE(None,w.DWORD,c.POINTER(w.LPWSTR))
    class STATUS(c.Structure):
        _fields_=[(field,w.DWORD) for field in ('type','state','controls','win32_exit','service_exit','checkpoint','wait_hint')]
    class ENTRY(c.Structure):
        _fields_=[('name',w.LPWSTR),('main',MAIN)]
    advapi.RegisterServiceCtrlHandlerExW.argtypes=[w.LPCWSTR,HANDLER,w.LPVOID]
    advapi.RegisterServiceCtrlHandlerExW.restype=w.HANDLE
    advapi.SetServiceStatus.argtypes=[w.HANDLE,c.POINTER(STATUS)]
    advapi.SetServiceStatus.restype=w.BOOL
    advapi.StartServiceCtrlDispatcherW.argtypes=[c.POINTER(ENTRY)]
    advapi.StartServiceCtrlDispatcherW.restype=w.BOOL
    stop=threading.Event()
    mutex=threading.RLock()
    handle=None
    current=2  # START_PENDING
    result=1

    def report(state,code=0):
        nonlocal current
        with mutex:
            if current==3 and state==4:  # No RUNNING after STOP_PENDING.
                return
            status=STATUS(0x10,state,0x5 if state==4 else 0,
                          1066 if code else 0,code,1 if state in (2,3) else 0,
                          30000 if state in (2,3) else 0)
            if not advapi.SetServiceStatus(handle,c.byref(status)):
                raise OSError('SCM status failed')
            current=state

    @HANDLER
    def control(code, event_type, event_data, context):
        if code in (1,5):  # STOP, SHUTDOWN
            with mutex:
                stop.set()
                if current in (2,4):
                    try:
                        report(3)
                    except OSError:
                        pass
            return 0
        return 0 if code==4 else 120  # INTERROGATE / unsupported

    @MAIN
    def service_main(argc,argv):
        nonlocal handle,result
        handle=advapi.RegisterServiceCtrlHandlerExW(name,control,None)
        if not handle:
            return
        try:
            report(2)
            result=run_loop(config,stop,interval,max_events,max_bytes,
                            ready=lambda:report(4),require_encrypted=True,startup_check=startup_check)
        except Exception:
            result=1
        finally:
            try:
                report(1,result)
            except OSError:
                result=1

    entries=(ENTRY*2)(ENTRY(name,service_main),ENTRY(None,MAIN()))
    if not advapi.StartServiceCtrlDispatcherW(entries):
        raise OSError('SCM dispatcher failed')
    return result
