"""Synthetic HTTPS identity provider for QA only; never used by runtime."""
import base64
import hashlib
import ipaddress
import json
import secrets
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, UTC
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from cryptography.x509.oid import NameOID

from bastion.core import canonical
from bastion.oidc import Federation, Transport
from bastion.oidc_policy import b64url, load_signed, sign_document


class Provider:
    def __init__(self,directory):
        self.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.attacker_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        tls=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.now(UTC)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Bastion QA local issuer')])
        certificate=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(tls.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=1))
                     .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False)
                     .add_extension(x509.BasicConstraints(ca=True,path_length=None),True).sign(tls,hashes.SHA256()))
        directory=Path(directory)
        pem=directory/'issuer.crt';key=directory/'issuer.key'
        pem.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key.write_bytes(tls.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
        self.server=ThreadingHTTPServer(('127.0.0.1',0),ProviderHandler)
        self.server.fixture=self
        self.issuer=f'https://127.0.0.1:{self.server.server_port}'
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem,key)
        self.server.socket=context.wrap_socket(self.server.socket,server_side=True)
        self.context=ssl.create_default_context(cafile=str(pem))
        self.codes={}
        self.lock=threading.Lock()
        self.claims={}
        self.algorithm='RS256'
        self.bad_signature=False
        self.metadata_patch={}
        self.duplicate_key=False
        self.token_requests=0
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def metadata(self):
        return {'issuer':self.issuer,'authorization_endpoint':self.issuer+'/authorize',
                'token_endpoint':self.issuer+'/token','jwks_uri':self.issuer+'/keys',
                'response_types_supported':['code'],'code_challenge_methods_supported':['S256'],
                'id_token_signing_alg_values_supported':['RS256'],
                'token_endpoint_auth_methods_supported':['client_secret_basic'],**self.metadata_patch}

    def jwks(self):
        key=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        key|={'kid':'fixture-key','use':'sig','alg':'RS256'}
        return {'keys':[key,key] if self.duplicate_key else [key]}

    def document(self,tenant='alpha'):
        return {'tenant':tenant,'issuer':self.issuer,'client_id':'bastion-qa','revision':1,
                'expires_at':int(time.time())+3600,'acr_values':['urn:qa:mfa'],'max_age':900,
                'idle_seconds':60,'absolute_seconds':600,
                'subjects':{'admin-sub':{'subject':'oidc:operator','role':'admin',
                         'policy':{'groups':['*'],'max_sensitivity':'restricted','assigned_only':False}},
                     'analyst-sub':{'subject':'oidc:analyst','role':'analyst',
                         'policy':{'groups':['blue'],'max_sensitivity':'internal','assigned_only':True}}}}

    def federation(self,store,redirect,doc=None):
        doc=self.document(getattr(store,'tenant','alpha')) if doc is None else doc
        digest=hashlib.sha256(canonical(doc).encode()).hexdigest()
        return Federation(store,doc,digest,'fixture-secret',redirect,Transport(self.context))


class ProviderHandler(BaseHTTPRequestHandler):
    def log_message(self,*_):
        pass

    def json(self,status,data,headers=None):
        raw=json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(raw)))
        for key,value in (headers or {}).items():
            self.send_header(key,value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        fixture=self.server.fixture
        path=urlsplit(self.path)
        if path.path=='/.well-known/openid-configuration':
            return self.json(200,fixture.metadata())
        if path.path=='/keys':
            return self.json(200,fixture.jwks())
        if path.path=='/authorize':
            query={k:v[0] for k,v in parse_qs(path.query).items()}
            if (query.get('client_id')!='bastion-qa' or query.get('response_type')!='code'
                    or query.get('code_challenge_method')!='S256' or not query.get('nonce')
                    or not query.get('code_challenge') or not query.get('state')):
                return self.json(400,{'error':'fixture_invalid_request'})
            code=secrets.token_urlsafe(24)
            with fixture.lock:
                fixture.codes[code]=query
            location=query['redirect_uri']+'?'+urlencode({'code':code,'state':query['state'],'iss':fixture.issuer})
            return self.json(303,{}, {'Location':location})
        # Explicit redirect fixture, which runtime Transport must never follow.
        if path.path=='/redirect':
            return self.json(302,{}, {'Location':fixture.issuer+'/keys'})
        return self.json(404,{})

    def do_POST(self):
        fixture=self.server.fixture
        if self.path!='/token':
            return self.json(404,{})
        fixture.token_requests+=1
        form={k:v[0] for k,v in parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode()).items()}
        expected='Basic '+base64.b64encode(b'bastion-qa:fixture-secret').decode()
        with fixture.lock:
            flow=fixture.codes.pop(form.get('code'),None)
        if (not flow or self.headers.get('Authorization')!=expected
                or form.get('grant_type')!='authorization_code' or form.get('redirect_uri')!=flow['redirect_uri']
                or b64url(hashlib.sha256(form.get('code_verifier','').encode()).digest())!=flow['code_challenge']):
            return self.json(400,{'error':'invalid_grant'})
        now=int(time.time())
        claims={'iss':fixture.issuer,'sub':'admin-sub','aud':'bastion-qa','exp':now+300,'iat':now,
                'auth_time':now,'acr':'urn:qa:mfa','nonce':flow['nonce'],'role':'admin',
                'groups':['*'],'tenant':'evil-tenant'} | fixture.claims
        claims={k:v for k,v in claims.items() if v is not None}
        key=fixture.attacker_key if fixture.bad_signature else fixture.key
        if fixture.algorithm=='HS256':
            key='fixture-incompatible-hmac-secret-long-enough'
        token=jwt.encode(claims,key,algorithm=fixture.algorithm,headers={'kid':'fixture-key'})
        return self.json(200,{'id_token':token,'access_token':'not-a-bastion-credential','token_type':'Bearer'})


def signed_bundle(directory,document):
    directory=Path(directory)
    private=ed25519.Ed25519PrivateKey.generate()
    signed=directory/'signed.json';key=directory/'signing-public.pem'
    signed.write_text(json.dumps(sign_document(document,private)),encoding='utf-8')
    key.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    return load_signed(signed,key),signed,key,private
