"""Standalone trusted service launcher. Use an absolute path and Python -I -B.

The launcher is copied once into an administrator-controlled read-only directory.
It verifies the locally trusted Ed25519 signature and complete file inventory
before importing code from a selected release.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys

MANIFEST_NAME='.bastion-update.json'
MAX_MANIFEST=1048576
MAX_FILE=8*1024*1024
MAX_TOTAL=64*1024*1024
MAX_FILES=2048
VERSION=re.compile(r'(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})')
HEX=re.compile(r'[a-f0-9]{64}')


def canonical(doc):
    return json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')


def read_limited(path,limit):
    with Path(path).open('rb') as stream:
        raw=stream.read(limit+1)
    if len(raw)>limit:
        raise ValueError('File too large')
    return raw


def strict_json(raw):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result:
                raise ValueError('Duplicate JSON key')
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid JSON')))


def safe_name(name):
    if not isinstance(name,str) or not name or len(name)>240 or '\\' in name:
        raise ValueError('Invalid archive path')
    parts=name.split('/')
    for part in parts:
        if (not re.fullmatch(r'[A-Za-z0-9_.-]+',part) or part in ('.','..') or part.endswith('.')
                or re.fullmatch(r'(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])',part.split('.')[0])):
            raise ValueError('Invalid archive path')
    return PurePosixPath(*parts)


def validate_manifest(doc):
    if (not isinstance(doc,dict) or set(doc)!={'format','version','archive_sha256','spool_schemas','files'}
            or doc['format']!='bastion-collector-update-v1' or not isinstance(doc['version'],str)
            or not VERSION.fullmatch(doc['version']) or tuple(map(int,doc['version'].split('.')))<(0,11,0)
            or not isinstance(doc['archive_sha256'],str) or not HEX.fullmatch(doc['archive_sha256'])
            or doc['spool_schemas']!=[1,2] or any(type(x) is not int for x in doc['spool_schemas'])):
        raise ValueError('Invalid update manifest')
    files=doc['files']
    if not isinstance(files,dict) or not 1<=len(files)<=MAX_FILES:
        raise ValueError('Invalid file inventory')
    names=set()
    total=0
    for name,entry in files.items():
        safe_name(name)
        if name.casefold() in names or name.casefold()==MANIFEST_NAME:
            raise ValueError('Duplicate or reserved filename')
        names.add(name.casefold())
        if (not isinstance(entry,dict) or set(entry)!={'sha256','size'} or not isinstance(entry['sha256'],str)
                or not HEX.fullmatch(entry['sha256']) or type(entry['size']) is not int or not 0<=entry['size']<=MAX_FILE):
            raise ValueError('Invalid file digest')
        total+=entry['size']
    required={'bastion/__init__.py','bastion/collector.py','bastion/collector_spool.py',
              'bastion/collector_runtime.py','tools/collector_entry.py'}
    if not required <= set(files) or total>MAX_TOTAL:
        raise ValueError('Incomplete release or excessive size')
    return doc


def verify_envelope(raw,public_key):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    envelope=strict_json(raw)
    if not isinstance(envelope,dict) or set(envelope)!={'manifest','signature'}:
        raise ValueError('Invalid update envelope')
    manifest=validate_manifest(envelope['manifest'])
    key=serialization.load_pem_public_key(read_limited(public_key,16384))
    if not isinstance(key,Ed25519PublicKey):
        raise ValueError('Ed25519 public key required')
    try:
        sig=base64.b64decode(envelope['signature'],validate=True)
        key.verify(sig,canonical(manifest))
    except (ValueError,TypeError,InvalidSignature):
        raise ValueError('Invalid update signature') from None
    return manifest


def verify_release(directory,public_key,version):
    directory=Path(directory)
    if directory.resolve(strict=True)!=directory.absolute() or not directory.is_dir():
        raise ValueError('Invalid release directory')
    manifest_path=directory/MANIFEST_NAME
    if manifest_path.is_symlink() or manifest_path.resolve(strict=True)!=manifest_path.absolute():
        raise ValueError('Invalid manifest path')
    doc=verify_envelope(read_limited(manifest_path,MAX_MANIFEST),public_key)
    if doc['version']!=version:
        raise ValueError('Wrong version')
    actual=set()
    # No unsigned files (including bytecode or shadow packages) may be imported.
    for path in directory.rglob('*'):
        if path.is_symlink() or path.resolve(strict=True)!=path.absolute():
            raise ValueError('Link inside release')
        if path.is_dir():
            continue
        name=path.relative_to(directory).as_posix()
        if name.casefold()==MANIFEST_NAME:
            continue
        if not path.is_file() or name not in doc['files']:
            raise ValueError('Unexpected file in release')
        expected=doc['files'][name]
        raw=read_limited(path,expected['size'])
        if len(raw)!=expected['size'] or hashlib.sha256(raw).hexdigest()!=expected['sha256']:
            raise ValueError('Installed file digest mismatch')
        actual.add(name)
    if actual!=set(doc['files']):
        raise ValueError('Missing installed file')
    return doc


def deployment_binding(config):
    portable={k:config[k] for k in ('url','source_id','asset_id')}
    portable['spool']=os.path.normcase(str(Path(config['spool']).resolve()))
    return hashlib.sha256(canonical(portable)).hexdigest()


def pointer_file(root):
    doc=strict_json(read_limited(Path(root)/'current.json',4096))
    if (not isinstance(doc,dict) or set(doc)!={'current','previous','binding'}
            or not isinstance(doc['current'],str) or not VERSION.fullmatch(doc['current'])
            or (doc['previous'] is not None and (not isinstance(doc['previous'],str) or not VERSION.fullmatch(doc['previous'])))
            or not isinstance(doc['binding'],str) or not HEX.fullmatch(doc['binding'])):
        raise ValueError('Invalid deployment selector')
    return doc


def main():
    parser=argparse.ArgumentParser(description='BASTION GRID collector service')
    parser.add_argument('--config',required=True)
    parser.add_argument('--deployment',help='Локальный каталог подписанных выпусков')
    parser.add_argument('--public-key',help='Доверенный Ed25519 public key для deployment')
    parser.add_argument('--windows-service')
    parser.add_argument('--interval',type=int,default=60)
    parser.add_argument('--max-events',type=int,default=1000)
    parser.add_argument('--max-bytes',type=int,default=4194304)
    args=parser.parse_args()
    sys.dont_write_bytecode=True
    os.umask(0o077)
    try:
        startup_check=lambda:None
        if args.deployment:
            if not args.public_key:
                raise ValueError('Public key required')
            root=Path(args.deployment).resolve(strict=True)
            pointer=pointer_file(root)
            version=pointer['current']
            release=root/'versions'/version
            verify_release(release,args.public_key,version)
        else:
            release=Path(__file__).resolve().parents[1]
        sys.path.insert(0,str(release))
        from bastion.collector import config_file
        from bastion.collector_runtime import foreground,windows_service
        config=config_file(args.config)
        if args.deployment:
            if pointer['binding']!=deployment_binding(config):
                raise ValueError('Wrong deployment binding')
            def startup_check():
                # Recheck the selector after acquiring the same spool lock used by activate.
                if pointer_file(root)!=pointer:
                    raise ValueError('Deployment selection changed')
        if args.windows_service:
            return windows_service(args.windows_service,config,args.interval,args.max_events,args.max_bytes,startup_check)
        return foreground(config,args.interval,args.max_events,args.max_bytes,require_encrypted=True,startup_check=startup_check)
    except (ValueError,KeyError,OSError,ImportError):
        if sys.stderr:
            print('Collector service: ошибка запуска',file=sys.stderr)
        return 1


if __name__=='__main__':
    raise SystemExit(main())
