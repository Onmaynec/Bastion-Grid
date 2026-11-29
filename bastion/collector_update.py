"""Administrator-driven offline signing, staging, activation and rollback.

No network access, background download or remote execution. The service account
must have read-only access to the trusted launcher, release tree and public key.
"""
import argparse
import ast
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import zipfile
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tools.collector_entry import (MANIFEST_NAME,MAX_MANIFEST,MAX_FILE,MAX_TOTAL,MAX_FILES,VERSION,
    canonical,read_limited,safe_name,validate_manifest,verify_envelope,verify_release,deployment_binding,pointer_file)
from .collector import config_file
from .collector_runtime import verify_readonly
from .collector_spool import process_lock,atomic_json,sync_directory

MAX_ARCHIVE=32*1024*1024


def literal_field(raw,field):
    tree=ast.parse(raw.decode('utf-8'))
    nodes=[x for x in tree.body if isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id==field for t in x.targets)]
    if len(nodes)!=1:
        raise ValueError('Missing release metadata')
    return ast.literal_eval(nodes[0].value)


def archive_inventory(raw):
    """Read a bounded, portable, non-link archive with a single known root."""
    files={}
    entries=set()
    total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist()
        if len(infos)>MAX_FILES:
            raise ValueError('Too many archive entries')
        for info in infos:
            name=info.filename
            if name=='Bastion-Grid/' and info.is_dir():
                continue
            if not name.startswith('Bastion-Grid/'):
                raise ValueError('Wrong archive root')
            relative=name[len('Bastion-Grid/'):].rstrip('/')
            safe_name(relative)
            if relative.casefold() in entries or relative.casefold()==MANIFEST_NAME:
                raise ValueError('Duplicate or reserved archive path')
            entries.add(relative.casefold())
            mode=stat.S_IFMT(info.external_attr>>16)
            if info.is_dir():
                if mode not in (0,stat.S_IFDIR):
                    raise ValueError('Invalid directory')
                continue
            if mode not in (0,stat.S_IFREG) or info.flag_bits & 1:
                raise ValueError('Link, special file or encrypted ZIP')
            total+=info.file_size
            if info.file_size>MAX_FILE or total>MAX_TOTAL:
                raise ValueError('Archive too large')
            with archive.open(info) as stream:
                data=stream.read(info.file_size+1)
            if len(data)!=info.file_size:
                raise ValueError('Invalid ZIP size')
            files[relative]=data
    lower={name.casefold() for name in files}
    for name in lower:
        parts=name.split('/')
        if any('/'.join(parts[:i]) in lower for i in range(1,len(parts))):
            raise ValueError('File/directory conflict')
    version=literal_field(files['bastion/__init__.py'],'__version__')
    schemas=literal_field(files['bastion/collector.py'],'SUPPORTED_SPOOL_SCHEMAS')
    doc={'format':'bastion-collector-update-v1','version':version,'archive_sha256':hashlib.sha256(raw).hexdigest(),
         'spool_schemas':list(schemas),'files':{name:{'sha256':hashlib.sha256(data).hexdigest(),'size':len(data)}
                                             for name,data in files.items()}}
    return validate_manifest(doc),files


def sign(archive,private_key,output):
    doc,_=archive_inventory(read_limited(archive,MAX_ARCHIVE))
    key=serialization.load_pem_private_key(read_limited(private_key,16384),password=None)
    if not isinstance(key,Ed25519PrivateKey):
        raise ValueError('Ed25519 private key required')
    envelope={'manifest':doc,'signature':base64.b64encode(key.sign(canonical(doc))).decode('ascii')}
    with Path(output).open('xb') as stream:
        stream.write(canonical(envelope)+b'\n')
        stream.flush();os.fsync(stream.fileno())
    return {'signed':doc['version'],'files':len(doc['files'])}


def stage(root,archive,envelope,public_key):
    root=Path(root).resolve()
    raw=read_limited(envelope,MAX_MANIFEST)
    signed=verify_envelope(raw,public_key)
    computed,files=archive_inventory(read_limited(archive,MAX_ARCHIVE))
    if computed!=signed:
        raise ValueError('Archive digest or inventory mismatch')
    versions=root/'versions'
    versions.mkdir(parents=True,exist_ok=True)
    if versions.resolve()!=versions:
        raise ValueError('Linked version directory')
    with process_lock(root/'deployment'):
        target=versions/signed['version']
        if target.exists() or target.is_symlink():
            raise ValueError('Version already staged')
        temporary=Path(tempfile.mkdtemp(prefix='.staging-',dir=versions))
        try:
            for name,data in files.items():
                dest=temporary.joinpath(*safe_name(name).parts)
                dest.parent.mkdir(parents=True,exist_ok=True)
                with dest.open('xb') as stream:
                    stream.write(data)
                    stream.flush();os.fsync(stream.fileno())
            with (temporary/MANIFEST_NAME).open('xb') as stream:
                stream.write(raw)
                stream.flush();os.fsync(stream.fileno())
            verify_release(temporary,public_key,signed['version'])
            # Flush nested metadata as well as files before making the directory visible.
            for directory in sorted((p for p in temporary.rglob('*') if p.is_dir()),key=lambda p:len(p.parts),reverse=True):
                sync_directory(directory)
            sync_directory(temporary)
            os.rename(temporary,target)
            sync_directory(versions)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
    return {'staged':signed['version'],'files':len(files)}


def activate(root,config,public_key,version=None,rollback=False):
    root=Path(root).resolve(strict=True)
    with process_lock(config['spool']),process_lock(root/'deployment'):
        previous=pointer_file(root) if (root/'current.json').exists() else None
        bound=deployment_binding(config)
        if previous and previous['binding']!=bound:
            raise ValueError('Deployment belongs to another spool')
        if rollback:
            if not previous or previous['previous'] is None:
                raise ValueError('No previous version')
            version=previous['previous']
        elif (not isinstance(version,str) or not VERSION.fullmatch(version)
              or (previous and tuple(map(int,version.split('.')))<=tuple(map(int,previous['current'].split('.'))))):
            raise ValueError('Activation must select a newer version; use explicit rollback')
        release=root/'versions'/version
        manifest=verify_release(release,public_key,version)
        state=verify_readonly(config)
        if state['schema']!=2 or state['schema'] not in manifest['spool_schemas']:
            raise ValueError('Service deployment requires verified encrypted spool')
        doc={'current':version,'previous':previous['current'] if previous else None,'binding':bound}
        atomic_json(root/'current.json',doc)
        return {'current':version,'previous':doc['previous'],'queued':state['verified']}


def main():
    parser=argparse.ArgumentParser(description='BASTION GRID offline collector update')
    sub=parser.add_subparsers(dest='command',required=True)
    signed=sub.add_parser('sign')
    for flag in ('archive','private-key','output'):
        signed.add_argument('--'+flag,required=True)
    staged=sub.add_parser('stage')
    for flag in ('root','archive','manifest','public-key'):
        staged.add_argument('--'+flag,required=True)
    for command in ('activate','rollback'):
        p=sub.add_parser(command)
        for flag in ('root','config','public-key'):
            p.add_argument('--'+flag,required=True)
        if command=='activate':
            p.add_argument('--version',required=True)
    status=sub.add_parser('status');status.add_argument('--root',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    try:
        if args.command=='sign':
            result=sign(args.archive,args.private_key,args.output)
        elif args.command=='stage':
            result=stage(args.root,args.archive,args.manifest,args.public_key)
        elif args.command=='status':
            pointer=pointer_file(Path(args.root))
            result={k:pointer[k] for k in ('current','previous')}
        else:
            result=activate(args.root,config_file(args.config),args.public_key,getattr(args,'version',None),
                            args.command=='rollback')
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return 0
    except (ValueError,OSError,KeyError,TypeError,zipfile.BadZipFile,RuntimeError,SyntaxError):
        print('Обновление отклонено; проверьте подпись, версию, архив, spool и остановку службы.')
        return 1


if __name__=='__main__':
    raise SystemExit(main())
