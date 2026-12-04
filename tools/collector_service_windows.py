"""Explicit local Windows SCM setup/control. Never installs a service on import."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

NAME=re.compile(r'BastionGridCollector(?:-[A-Za-z0-9_-]{1,48})?')


def validate_name(name):
    if not isinstance(name,str) or not NAME.fullmatch(name):
        raise ValueError('Use BastionGridCollector[-instance]')
    return name


def sc(*args,check=True):
    # Use system32 directly; never resolve an executable from an untrusted cwd.
    executable=Path(os.environ['SystemRoot'])/'System32'/'sc.exe'
    return subprocess.run([str(executable),*args],check=check,timeout=30)


def with_service(name,access,action):
    import ctypes as c
    from ctypes import wintypes as w
    advapi=c.WinDLL('advapi32',use_last_error=True)
    advapi.OpenSCManagerW.argtypes=[w.LPCWSTR,w.LPCWSTR,w.DWORD]
    advapi.OpenSCManagerW.restype=w.HANDLE
    advapi.OpenServiceW.argtypes=[w.HANDLE,w.LPCWSTR,w.DWORD]
    advapi.OpenServiceW.restype=w.HANDLE
    advapi.CloseServiceHandle.argtypes=[w.HANDLE]
    advapi.CloseServiceHandle.restype=w.BOOL
    scm=advapi.OpenSCManagerW(None,None,0x1)
    if not scm:
        raise OSError(c.get_last_error(),'OpenSCManager failed')
    try:
        service=advapi.OpenServiceW(scm,validate_name(name),access)
        if not service:
            raise OSError(c.get_last_error(),'OpenService failed')
        try:
            return action(advapi,service,c,w)
        finally:
            advapi.CloseServiceHandle(service)
    finally:
        advapi.CloseServiceHandle(scm)


def state(name):
    def query(advapi,service,c,w):
        class STATUS(c.Structure):
            _fields_=[(field,w.DWORD) for field in ('type','state','controls','win32_exit','service_exit','checkpoint','wait_hint')]
        status=STATUS()
        advapi.QueryServiceStatus.argtypes=[w.HANDLE,c.POINTER(STATUS)]
        advapi.QueryServiceStatus.restype=w.BOOL
        if not advapi.QueryServiceStatus(service,c.byref(status)):
            raise OSError(c.get_last_error(),'QueryServiceStatus failed')
        return status.state
    return with_service(name,0x4,query)


def recovery(name):
    def configure(advapi,service,c,w):
        class ACTION(c.Structure):
            _fields_=[('type',w.DWORD),('delay',w.DWORD)]
        class FAILURE(c.Structure):
            _fields_=[('reset',w.DWORD),('reboot_message',w.LPWSTR),('command',w.LPWSTR),
                      ('count',w.DWORD),('actions',c.POINTER(ACTION))]
        class FLAG(c.Structure):
            _fields_=[('on_non_crash',w.BOOL)]
        actions=(ACTION*3)(ACTION(1,5000),ACTION(1,10000),ACTION(0,0))
        failure=FAILURE(900,None,None,3,actions)
        advapi.ChangeServiceConfig2W.argtypes=[w.HANDLE,w.DWORD,w.LPVOID]
        advapi.ChangeServiceConfig2W.restype=w.BOOL
        if not advapi.ChangeServiceConfig2W(service,2,c.byref(failure)):
            raise OSError(c.get_last_error(),'Failure policy failed')
        flag=FLAG(True)
        if not advapi.ChangeServiceConfig2W(service,4,c.byref(flag)):
            raise OSError(c.get_last_error(),'Failure flag failed')
    # SERVICE_CHANGE_CONFIG | SERVICE_START, required for restart actions.
    return with_service(name,0x2|0x10,configure)


def install(name,python,launcher,config,interval=60,deployment=None,public_key=None):
    if os.name!='nt':
        raise ValueError('Windows only')
    validate_name(name)
    if not 5<=interval<=3600:
        raise ValueError('Invalid interval')
    paths=[str(Path(x).resolve(strict=True)) for x in (python,launcher,config)]
    if not all(Path(x).is_file() for x in paths):
        raise ValueError('Expected existing files')
    argv=[paths[0],'-I','-B',paths[1],'--config',paths[2],'--windows-service',name,'--interval',str(interval)]
    if bool(deployment)!=bool(public_key):
        raise ValueError('Both deployment and public key required')
    if deployment:
        argv+=['--deployment',str(Path(deployment).resolve(strict=True)),'--public-key',
               str(Path(public_key).resolve(strict=True))]
    # SCM command line preserves quoted absolute paths, including spaces.
    line=subprocess.list2cmdline(argv)
    sc('create',name,'binPath=',line,'type=','own','start=','demand',
       'obj=','NT AUTHORITY\\LocalService','DisplayName=','BASTION GRID Collector')
    try:
        sc('sidtype',name,'unrestricted')
        recovery(name)
    except (OSError,subprocess.SubprocessError):
        sc('delete',name,check=False)
        raise


def main():
    parser=argparse.ArgumentParser(description='BASTION GRID — explicit Windows SCM management')
    parser.add_argument('operation',choices=['install','start','stop','status','remove'])
    parser.add_argument('--name',default='BastionGridCollector')
    parser.add_argument('--python',default=sys.executable)
    parser.add_argument('--launcher',default=str(Path(__file__).with_name('collector_entry.py')))
    parser.add_argument('--config')
    parser.add_argument('--interval',type=int,default=60)
    parser.add_argument('--deployment')
    parser.add_argument('--public-key')
    args=parser.parse_args()
    try:
        if os.name!='nt':
            raise ValueError('Windows only')
        name=validate_name(args.name)
        if args.operation=='install':
            if not args.config:
                raise ValueError('config required')
            install(name,args.python,args.launcher,args.config,args.interval,args.deployment,args.public_key)
        elif args.operation=='remove':
            if state(name)!=1:
                raise ValueError('Stop service before removing')
            sc('delete',name)
        else:
            sc({'start':'start','stop':'stop','status':'query'}[args.operation],name)
        return 0
    except (ValueError,OSError,subprocess.SubprocessError):
        print('Операция SCM не выполнена. Проверьте права администратора, имя и состояние службы.')
        return 1


if __name__=='__main__':
    raise SystemExit(main())
