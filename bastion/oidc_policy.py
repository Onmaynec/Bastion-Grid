"""Offline Ed25519 policy signing and strict federated policy validation."""
import argparse
import base64
import hashlib
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

from .access import validate_policy
from .core import Problem, canonical, exact_fields, require

MAX_POLICY = 1048576
ROLES = {'admin', 'lead', 'analyst', 'auditor'}


def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def unb64url(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('invalid base64url')
    data = base64.b64decode(value+'='*(-len(value)%4), altchars=b'-_', validate=True)
    if b64url(data) != value:
        raise ValueError('noncanonical base64url')
    return data


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON property')
            result[key] = value
        return result
    def invalid(_):
        raise ValueError('nonfinite JSON number')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def read_limited(path, limit=MAX_POLICY):
    with Path(path).open('rb') as stream:
        raw = stream.read(limit+1)
    if len(raw) > limit:
        raise ValueError('file too large')
    return raw


def https_origin(url):
    if not isinstance(url,str) or len(url)>2048 or any(ord(c)<33 or ord(c)>126 for c in url):
        raise ValueError('invalid HTTPS endpoint')
    parts = urlsplit(url)
    if (parts.scheme != 'https' or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or '\\' in url):
        raise ValueError('invalid HTTPS endpoint')
    return parts.hostname.lower(), parts.port or 443


def validate_document(doc, now=None):
    now = time.time() if now is None else now
    fields = {'tenant','issuer','client_id','revision','expires_at','acr_values','max_age',
              'idle_seconds','absolute_seconds','subjects'}
    exact_fields(doc,fields,fields)
    require(isinstance(doc['tenant'],str) and 1<=len(doc['tenant'])<=200 and doc['tenant'].strip()==doc['tenant'])
    https_origin(doc['issuer'])
    require(isinstance(doc['client_id'],str) and 1<=len(doc['client_id'])<=200
            and all(32<ord(c)<127 for c in doc['client_id']))
    require(type(doc['revision']) is int and 1<=doc['revision']<=2**63-1)
    require(type(doc['expires_at']) is int and now<doc['expires_at']<=now+366*86400)
    for name,low,high in [('max_age',60,3600),('idle_seconds',30,900),('absolute_seconds',60,900)]:
        require(type(doc[name]) is int and low<=doc[name]<=high)
    require(doc['idle_seconds']<=doc['absolute_seconds']<=doc['max_age'])
    acr = doc['acr_values']
    require(isinstance(acr,list) and 1<=len(acr)<=10 and all(isinstance(x,str) and 1<=len(x)<=128
            and all(32<ord(c)<127 for c in x) for x in acr))
    require(len(set(acr))==len(acr))
    subjects = doc['subjects']
    require(isinstance(subjects,dict) and 1<=len(subjects)<=1000)
    names = set()
    has_admin = False
    for subject,mapping in subjects.items():
        require(isinstance(subject,str) and 1<=len(subject)<=255 and all(32<ord(c)<127 for c in subject))
        exact_fields(mapping,{'subject','role','policy'},{'subject','role','policy'})
        name = mapping['subject']
        require(isinstance(name,str) and re.fullmatch(r'oidc:[A-Za-z0-9._-]{1,94}',name) is not None)
        require(name not in names and isinstance(mapping['role'],str) and mapping['role'] in ROLES)
        names.add(name)
        policy = validate_policy(mapping['policy'])
        # Canonical scopes avoid ambiguous ordering or wildcard interpretations.
        require(policy==mapping['policy'])
        if mapping['role']=='admin' and policy=={'groups':['*'],'max_sensitivity':'restricted','assigned_only':False}:
            has_admin = True
    require(has_admin, message='Требуется хотя бы один OIDC admin с полным scope')
    return doc


def load_signed(path, public_key_path, now=None):
    envelope = strict_json(read_limited(path))
    exact_fields(envelope,{'policy','signature'},{'policy','signature'})
    data = canonical(envelope['policy']).encode('utf-8')
    public = serialization.load_pem_public_key(read_limited(public_key_path,16384))
    if not isinstance(public,Ed25519PublicKey):
        raise ValueError('Ed25519 public key required')
    public.verify(unb64url(envelope['signature']),data)
    doc = validate_document(envelope['policy'],now)
    return doc, hashlib.sha256(data).hexdigest()


def sign_document(doc, private):
    validate_document(doc)
    if not isinstance(private,Ed25519PrivateKey):
        raise ValueError('Ed25519 private key required')
    return {'policy':doc,'signature':b64url(private.sign(canonical(doc).encode('utf-8')))}


def restore_identity(store,doc,digest,subject,reason):
    """Trusted local recovery; only a current, signed mapping may be re-enabled."""
    require(isinstance(reason,str) and 1<=len(reason.strip())<=1000)
    require(getattr(store,'tenant',doc['tenant'])==doc['tenant'])
    mapping=next(((sub,m) for sub,m in doc['subjects'].items() if m['subject']==subject),None)
    require(mapping is not None,'not_found','OIDC subject отсутствует в текущей политике',404)
    external,m=mapping
    with store.tx() as db:
        current=db.execute('SELECT * FROM federated_policy WHERE tenant=?',(doc['tenant'],)).fetchone()
        require(current is not None and current['digest']==digest and current['expires']>time.time(),
                'oidc_policy_inactive','Политика OIDC не является активной',409)
        row=db.execute('SELECT * FROM identities WHERE tenant=? AND oidc_issuer=? AND oidc_sub=?',
                       (doc['tenant'],doc['issuer'],external)).fetchone()
        require(row is not None and row['auth_method']=='oidc' and row['subject']==subject and row['revoked']
                and row['role']==m['role'] and row['policy']==canonical(m['policy']),
                'not_found','Нет отозванной учётной записи текущей политики',404)
        db.execute('DELETE FROM sessions WHERE identity_hash=?',(row['token_hash'],))
        db.execute('UPDATE identities SET revoked=0,expires=?,version=version+1 WHERE tenant=? AND id=?',
                   (doc['expires_at'],doc['tenant'],row['id']))
        store.audit(db,{'tenant':doc['tenant'],'subject':'local-administrator'},'identity.oidc.restored',
                    row['id'],{'reason':reason.strip(),'subject':subject,'policy_revision':doc['revision']})
    return {'restored':True}

def main():
    parser=argparse.ArgumentParser(description='Offline Ed25519 signing of OIDC mappings')
    sub=parser.add_subparsers(dest='command',required=True)
    sign=sub.add_parser('sign')
    sign.add_argument('document')
    sign.add_argument('output')
    sign.add_argument('--private-key',required=True)
    verify=sub.add_parser('verify',help='Проверить подпись и формат без активации')
    verify.add_argument('document')
    verify.add_argument('--public-key',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    try:
        if args.command=='verify':
            document,digest=load_signed(args.document,args.public_key)
            print(json.dumps({'valid':True,'tenant':document['tenant'],'revision':document['revision'],
                              'sha256':digest,'subjects':len(document['subjects'])},ensure_ascii=False))
            return
        private=serialization.load_pem_private_key(read_limited(args.private_key,16384),password=None)
        envelope=sign_document(strict_json(read_limited(args.document)),private)
        with open(args.output,'x',encoding='utf-8',newline='\n') as stream:
            stream.write(json.dumps(envelope,ensure_ascii=False,indent=2)+'\n')
        print('Политика подписана; private key не копировался')
    except (OSError,ValueError,TypeError,Problem,InvalidSignature):
        parser.exit(1,'Проверка или подписание политики завершились ошибкой; проверьте формат, срок и ключ\n')


if __name__=='__main__':
    main()
