"""Single-issuer OIDC Authorization Code + S256, signed mapping and bounded local sessions."""
import base64
import hashlib
import hmac
import secrets
import ssl
import threading
import time
from urllib.parse import urlencode, quote_plus, urlsplit
from urllib.request import build_opener, HTTPSHandler, ProxyHandler, HTTPRedirectHandler, Request

import jwt

from .core import Problem, canonical, require, uid
from .oidc_policy import b64url, unb64url, strict_json, https_origin, validate_document

FLOW_TTL=300
MAX_FLOWS=256
MAX_JSON=1048576


def denied():
    return Problem(401,'oidc_denied','Вход через OIDC не подтверждён')


def unavailable():
    return Problem(503,'oidc_unavailable','Провайдер OIDC недоступен или некорректно настроен')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*_args,**_kwargs):
        return None


class Transport:
    def __init__(self, context=None):
        self.opener=build_opener(ProxyHandler({}),NoRedirect(),
                                 HTTPSHandler(context=context or ssl.create_default_context()))

    def __call__(self,url,form=None,headers=None):
        try:
            request=Request(url,data=urlencode(form).encode('ascii') if form is not None else None,
                            headers={'Accept':'application/json',**(headers or {})})
            with self.opener.open(request,timeout=8) as response:
                if response.status!=200 or response.headers.get_content_type()!='application/json':
                    raise ValueError('invalid response')
                raw=response.read(MAX_JSON+1)
                if len(raw)>MAX_JSON:
                    raise ValueError('response too large')
            result=strict_json(raw)
            if not isinstance(result,dict):
                raise ValueError('invalid JSON object')
            return result
        except (OSError,ValueError,TypeError,RecursionError):
            raise unavailable() from None


class Federation:
    def __init__(self,store,document,policy_digest,client_secret,redirect_uri,transport=None):
        self.store=store
        self.policy=validate_document(document)
        if hashlib.sha256(canonical(document).encode('utf-8')).hexdigest()!=policy_digest:
            raise ValueError('Policy digest mismatch')
        self.digest=policy_digest
        self.tenant=document['tenant']
        if getattr(store,'tenant',self.tenant)!=self.tenant:
            raise ValueError('Policy tenant differs from PostgreSQL bound tenant')
        if not isinstance(client_secret,str) or not 1<=len(client_secret)<=4096:
            raise ValueError('Client secret is required')
        redirect=urlsplit(redirect_uri)
        if (redirect.scheme!='http' or redirect.hostname!='127.0.0.1' or redirect.username is not None
                or redirect.password is not None or not redirect.port or redirect.path!='/api/v1/oidc/callback'
                or redirect.query or redirect.fragment):
            raise ValueError('Expected exact loopback callback')
        self.redirect_uri=redirect_uri
        self.client_secret=client_secret
        self.transport=transport or Transport()
        self.flows={}
        self.lock=threading.Lock()
        self.metadata=self.discover()
        self.activate()

    def discover(self):
        issuer=self.policy['issuer']
        metadata=self.transport(issuer.rstrip('/')+'/.well-known/openid-configuration')
        try:
            if metadata.get('issuer')!=issuer:
                raise ValueError('issuer mismatch')
            for key in ('authorization_endpoint','token_endpoint','jwks_uri'):
                if https_origin(metadata[key])!=https_origin(issuer):
                    raise ValueError('endpoint outside pinned issuer origin')
            for key,value in [('response_types_supported','code'),('code_challenge_methods_supported','S256'),
                              ('id_token_signing_alg_values_supported','RS256'),
                              ('token_endpoint_auth_methods_supported','client_secret_basic')]:
                if not isinstance(metadata.get(key),list) or value not in metadata[key]:
                    raise ValueError('required capability missing')
            return {k:metadata[k] for k in ('authorization_endpoint','token_endpoint','jwks_uri')}
        except (KeyError,ValueError,TypeError):
            raise unavailable() from None

    def activate(self):
        p=self.policy
        with self.store.tx() as db:
            previous=db.execute('SELECT * FROM federated_policy WHERE tenant=?',(self.tenant,)).fetchone()
            if previous:
                if (previous['issuer']!=p['issuer'] or previous['client_id']!=p['client_id']
                        or p['revision']<previous['revision']
                        or (p['revision']==previous['revision'] and previous['digest']!=self.digest)):
                    raise ValueError('Policy rollback, conflicting revision or changed issuer/client')
                if p['revision']==previous['revision']:
                    return
            # Validate existing subjects before any change; do not rename an identity bound to a sub.
            existing=db.execute("SELECT * FROM identities WHERE tenant=? AND auth_method='oidc'",(self.tenant,)).fetchall()
            for row in existing:
                mapping=p['subjects'].get(row['oidc_sub'])
                if mapping and (row['subject']!=mapping['subject'] or row['oidc_issuer']!=p['issuer']):
                    raise ValueError('Federated subject binding cannot be renamed or rebound')
            for row in existing:
                mapping=p['subjects'].get(row['oidc_sub'])
                if mapping:
                    db.execute('UPDATE identities SET role=?,policy=?,expires=?,version=version+1 WHERE tenant=? AND id=?',
                               (mapping['role'],canonical(mapping['policy']),p['expires_at'],self.tenant,row['id']))
                else:
                    db.execute('UPDATE identities SET expires=0,version=version+1 WHERE tenant=? AND id=?',
                               (self.tenant,row['id']))
            db.execute("DELETE FROM sessions WHERE identity_hash IN (SELECT token_hash FROM identities "
                       "WHERE tenant=?)",(self.tenant,))
            db.execute('INSERT INTO federated_policy(tenant,issuer,client_id,revision,digest,expires) VALUES(?,?,?,?,?,?) '
                       'ON CONFLICT(tenant) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,expires=excluded.expires',
                       (self.tenant,p['issuer'],p['client_id'],p['revision'],self.digest,p['expires_at']))
            self.store.audit(db,{'tenant':self.tenant,'subject':'oidc-policy'},'oidc.policy.activated',
                             str(p['revision']),{'digest':self.digest,'revision':p['revision']})

    def active(self,db):
        current=db.execute('SELECT digest,expires FROM federated_policy WHERE tenant=?',(self.tenant,)).fetchone()
        require(current and current['digest']==self.digest and current['expires']>time.time(),
                'oidc_policy_inactive','Политика OIDC истекла или заменена',503)

    def start(self,reauth=False):
        with self.store.connect() as db:
            self.active(db)
        state,nonce,verifier,browser=(secrets.token_urlsafe(48) for _ in range(4))
        now=time.monotonic()
        with self.lock:
            self.flows={k:v for k,v in self.flows.items() if v['expires']>now}
            require(len(self.flows)<MAX_FLOWS,'rate_limited','Слишком много незавершённых входов',429)
            self.flows[state]={'nonce':nonce,'verifier':verifier,'browser':browser,'expires':now+FLOW_TTL,
                               'fresh_since':int(time.time()) if reauth else None}
        params={'response_type':'code','client_id':self.policy['client_id'],'redirect_uri':self.redirect_uri,
                'scope':'openid','state':state,'nonce':nonce,'code_challenge_method':'S256',
                'code_challenge':b64url(hashlib.sha256(verifier.encode('ascii')).digest()),
                'max_age':self.policy['max_age'],'acr_values':' '.join(self.policy['acr_values'])}
        if reauth:
            params.update(max_age=0,prompt='login')
        return self.metadata['authorization_endpoint']+'?'+urlencode(params),browser

    def consume(self,state,browser):
        if not isinstance(state,str) or not isinstance(browser,str) or len(state)>128 or len(browser)>128:
            raise denied()
        with self.lock:
            flow=self.flows.get(state)
            if not flow or flow['expires']<=time.monotonic() or not hmac.compare_digest(flow['browser'],browser):
                raise denied()
            del self.flows[state]
        return flow

    def complete(self,query,browser):
        # Consume state before network I/O. Failed exchange / claims cannot be retried with the same flow.
        if not isinstance(query,dict) or not set(query)<={'state','code','iss','session_state','error','error_description','error_uri'}:
            raise denied()
        if any(not isinstance(v,str) or len(v)>4096 for v in query.values()):
            raise denied()
        flow=self.consume(query.get('state'),browser)
        try:
            return self.exchange(query,flow)
        except Problem as error:
            # Only a valid, consumed flow is audited. Unbound callback spam does not
            # create audit rows; no claims, code, token or external error text is logged.
            with self.store.tx() as db:
                self.store.audit(db,{'tenant':self.tenant,'subject':'oidc'},'session.oidc.denied',
                                 'login',{'error_code':error.code})
            raise

    def exchange(self,query,flow):
        if 'error' in query or not query.get('code') or ('iss' in query and query['iss']!=self.policy['issuer']):
            raise denied()
        with self.store.connect() as db:
            self.active(db)
        client=self.policy['client_id']
        credentials=base64.b64encode((quote_plus(client)+':'+quote_plus(self.client_secret)).encode('ascii')).decode('ascii')
        response=self.transport(self.metadata['token_endpoint'],
              {'grant_type':'authorization_code','code':query['code'],'redirect_uri':self.redirect_uri,
               'code_verifier':flow['verifier']},
              {'Authorization':'Basic '+credentials,'Content-Type':'application/x-www-form-urlencoded'})
        if 'error' in response:
            raise denied()
        claims=self.verify_id_token(response.get('id_token'),flow['nonce'])
        if flow['fresh_since'] is not None and claims['auth_time']<flow['fresh_since']-10:
            raise denied()
        return self.create_session(claims)

    def verify_id_token(self,token,nonce):
        try:
            if not isinstance(token,str) or len(token)>32768:
                raise ValueError('invalid JWT')
            header_part,payload_part,signature=token.split('.')
            header=strict_json(unb64url(header_part))
            raw=strict_json(unb64url(payload_part))
            unb64url(signature)
            if not isinstance(header,dict) or not isinstance(raw,dict):
                raise ValueError('invalid JWT')
            if header.get('alg')!='RS256' or not isinstance(header.get('kid'),str) or not 1<=len(header['kid'])<=256:
                raise ValueError('invalid signing algorithm/key')
            if set(header)&{'crit','jku','jwk','x5u'} or header.get('typ','JWT')!='JWT':
                raise ValueError('unsupported JOSE extension')
            jwks=self.transport(self.metadata['jwks_uri'])
            keys=jwks.get('keys')
            if not isinstance(keys,list) or len(keys)>100:
                raise ValueError('invalid JWKS')
            matches=[key for key in keys if isinstance(key,dict) and key.get('kid')==header['kid']]
            if len(matches)!=1:
                raise ValueError('ambiguous or unknown kid')
            key=matches[0]
            if (key.get('kty')!='RSA' or key.get('use','sig')!='sig' or key.get('alg','RS256')!='RS256'
                    or ('key_ops' in key and key['key_ops']!=['verify'])):
                raise ValueError('not an RSA verification key')
            public=jwt.PyJWK.from_dict(key,algorithm='RS256').key
            if public.key_size<2048:
                raise ValueError('weak RSA key')
            claims=jwt.decode(token,public,algorithms=['RS256'],issuer=self.policy['issuer'],
                              audience=self.policy['client_id'],leeway=10,
                              options={'require':['iss','sub','aud','exp','iat','nonce','auth_time','acr']})
            now=time.time()
            if not all(type(claims[k]) is int for k in ('exp','iat','auth_time')):
                raise ValueError('invalid numeric claims')
            if ('nbf' in claims and type(claims['nbf']) is not int):
                raise ValueError('invalid nbf')
            if (claims['exp']<=now or claims['iat']>now+10 or claims['auth_time']>claims['iat']+10
                    or claims['auth_time']>now+10 or now-claims['auth_time']>self.policy['max_age']):
                raise ValueError('expired or stale authentication')
            aud=claims['aud']
            if not (isinstance(aud,str) or (isinstance(aud,list) and aud and all(isinstance(a,str) for a in aud))):
                raise ValueError('invalid audience')
            if ((isinstance(aud,list) and len(aud)>1) or 'azp' in claims) and claims.get('azp')!=self.policy['client_id']:
                raise ValueError('authorized party mismatch')
            if (not isinstance(claims['nonce'],str) or not hmac.compare_digest(claims['nonce'],nonce)
                    or claims['acr'] not in self.policy['acr_values'] or claims['sub'] not in self.policy['subjects']):
                raise ValueError('nonce, assurance or subject mismatch')
            return claims
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError,jwt.PyJWTError):
            raise denied() from None

    def create_session(self,claims):
        p=self.policy
        mapping=p['subjects'][claims['sub']]
        now=time.time()
        expires=min(now+p['absolute_seconds'],claims['exp'],claims['auth_time']+p['max_age'],p['expires_at'])
        require(expires>now,'oidc_denied','Вход через OIDC не подтверждён',401)
        token,csrf,sealed=secrets.token_urlsafe(32),secrets.token_urlsafe(32),secrets.token_hex(32)
        token_hash=hashlib.sha256(token.encode()).hexdigest()
        with self.store.tx() as db:
            self.active(db)
            row=db.execute('SELECT * FROM identities WHERE tenant=? AND oidc_issuer=? AND oidc_sub=?',
                           (self.tenant,p['issuer'],claims['sub'])).fetchone()
            if row is None:
                if db.execute('SELECT 1 FROM identities WHERE tenant=? AND subject=?',(self.tenant,mapping['subject'])).fetchone():
                    raise denied()
                identity_id=uid()
                db.execute("INSERT INTO identities(token_hash,tenant,subject,role,expires,revoked,id,version,policy,"
                           "auth_method,oidc_issuer,oidc_sub) VALUES(?,?,?,?,?,0,?,1,?,'oidc',?,?)",
                           (sealed,self.tenant,mapping['subject'],mapping['role'],p['expires_at'],identity_id,
                            canonical(mapping['policy']),p['issuer'],claims['sub']))
                row=db.execute('SELECT * FROM identities WHERE tenant=? AND id=?',(self.tenant,identity_id)).fetchone()
            if (row['revoked'] or row['expires']<=now or row['auth_method']!='oidc'
                    or row['subject']!=mapping['subject'] or row['role']!=mapping['role']
                    or row['policy']!=canonical(mapping['policy'])):
                raise denied()
            # Cleanup only this tenant's sessions, including idle-expired OIDC sessions.
            db.execute("DELETE FROM sessions WHERE identity_hash IN (SELECT token_hash FROM identities WHERE tenant=?) "
                       "AND (expires<=? OR (auth_method='oidc' AND last_seen+idle_seconds<=?))",(self.tenant,now,now))
            # At most five live sessions per identity. Older sessions are explicitly expired.
            rows=db.execute('SELECT id FROM sessions WHERE identity_hash=? ORDER BY created_at DESC,id DESC',
                            (row['token_hash'],)).fetchall()
            for old in rows[4:]:
                db.execute('DELETE FROM sessions WHERE id=?',(old['id'],))
            session_id=uid()
            db.execute("INSERT INTO sessions(token_hash,identity_hash,csrf,expires,id,created_at,last_seen,auth_method,"
                       "acr,auth_time,idle_seconds,policy_digest) VALUES(?,?,?,?,?,?,?,'oidc',?,?,?,?)",
                       (token_hash,row['token_hash'],csrf,expires,session_id,now,now,
                        claims['acr'],claims['auth_time'],p['idle_seconds'],self.digest))
            self.store.audit(db,row,'session.oidc.created',session_id,
                             {'acr':claims['acr'],'policy_revision':p['revision']})
        return token,max(1,int(expires-now))
