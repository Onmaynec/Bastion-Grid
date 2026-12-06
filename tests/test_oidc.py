"""Real HTTPS code exchange, cryptographic negatives and signed policy/session lifecycle."""
import copy
import hashlib
import http.client
import importlib.util
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, urlencode

from bastion.core import Store, Problem, canonical
from bastion.server import Server

HAS_OIDC=bool(importlib.util.find_spec('jwt') and importlib.util.find_spec('cryptography'))


@unittest.skipUnless(HAS_OIDC,'Optional OIDC dependencies not installed')
class OIDCTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.oidc_fixture import Provider
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.provider=Provider(cls.tmp.name)
        cls.addClassCleanup(cls.provider.close)

    def setUp(self):
        self.tmpdir=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.provider.claims={}
        self.provider.algorithm='RS256'
        self.provider.bad_signature=False
        self.provider.metadata_patch={}
        self.provider.duplicate_key=False
        self.store=Store(Path(self.tmpdir.name)/'lab.sqlite')
        self.lab_token=self.store.identity('alpha','local-admin','admin')
        self.collector=self.store.identity('alpha','collector','collector')
        self.other=self.store.identity('beta','other','admin')
        self.server=Server(('127.0.0.1',0),self.store)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.redirect=f'http://127.0.0.1:{self.server.server_port}/api/v1/oidc/callback'
        self.doc=self.provider.document()
        from tools.oidc_fixture import signed_bundle
        from bastion.oidc import Federation,Transport
        (document,digest),self.signed,self.public,self.private=signed_bundle(self.tmpdir.name,self.doc)
        self.federation=Federation(self.store,document,digest,'fixture-secret',self.redirect,Transport(self.provider.context))
        self.server.federation=self.federation

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self,path,method='GET',body=None,headers=None):
        connection=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=10)
        try:
            connection.request(method,path,json.dumps(body) if body is not None else None,
                               {'Content-Type':'application/json',**(headers or {})})
            response=connection.getresponse()
            return response.status,response.getheaders(),response.read()
        finally:
            connection.close()

    def authorize(self,url):
        parsed=urlsplit(url)
        conn=http.client.HTTPSConnection(parsed.hostname,parsed.port,context=self.provider.context,timeout=10)
        try:
            conn.request('GET',parsed.path+'?'+parsed.query)
            response=conn.getresponse()
            location=response.getheader('Location')
            response.read()
            self.assertEqual(response.status,303)
            return location
        finally:
            conn.close()

    @staticmethod
    def cookie(headers,name):
        return next(v.split(';',1)[0] for k,v in headers if k.lower()=='set-cookie' and v.startswith(name+'='))

    def flow(self,reauth=False):
        status,headers,raw=self.request('/api/v1/oidc/start','POST',{'reauth':True} if reauth else {})
        self.assertEqual(status,200)
        cookie=self.cookie(headers,'bg_oidc_flow')
        data=json.loads(raw)
        query=parse_qs(urlsplit(data['authorization_url']).query)
        self.assertEqual(query['code_challenge_method'],['S256'])
        self.assertNotIn('code_verifier',query)
        self.assertEqual(query['max_age'],['0' if reauth else '900'])
        if reauth:self.assertEqual(query['prompt'],['login'])
        self.assertTrue(query['nonce'][0])
        location=self.authorize(data['authorization_url'])
        parsed=urlsplit(location)
        return parsed.path+'?'+parsed.query,cookie

    def login(self,success=True):
        path,flow=self.flow()
        result=self.request(path,headers={'Cookie':flow})
        self.assertEqual(result[0],303)
        self.assertEqual(dict(result[1])['Location'],'/' if success else '/?oidc=failed')
        return self.cookie(result[1],'bg_session') if success else result

    def session(self,cookie):
        status,_,data=self.request('/api/v1/session',headers={'Cookie':cookie})
        self.assertEqual(status,200)
        return json.loads(data)

    def test_oidc_real_code_exchange_and_policy(self):
        self.assertEqual(json.loads(self.request('/api/v1/oidc/config')[2]),{'enabled':True})
        self.assertEqual(self.request('/api/v1/session','POST',{'token':self.lab_token})[0],401)
        self.assertEqual(self.request('/api/v1/assets',headers={'Authorization':'Bearer '+self.other})[0],401)
        cookie=self.login()
        p=self.session(cookie)
        self.assertEqual((p['auth_method'],p['subject'],p['tenant'],p['acr']),('oidc','oidc:operator','alpha','urn:qa:mfa'))
        self.assertEqual(self.request('/api/v1/assets','POST',{'hostname':'x','os':'Linux'}, {'Cookie':cookie})[0],403)
        auth={'Cookie':cookie,'X-CSRF-Token':p['csrf']}
        self.assertEqual(self.request('/api/v1/assets','POST',{'hostname':'x','os':'Linux','group':'blue'},auth)[0],200)
        self.assertEqual(self.request('/api/v1/assets','POST',{'hostname':'y','os':'Linux','group':'red'},auth)[0],200)
        self.assertEqual(self.request('/api/v1/identities','POST',{'subject':'unapproved','role':'admin','ttl_seconds':600,
              'policy':p['policy']},auth)[0],403)
        # External role / groups / tenant claims are ignored in favour of signed mapping.
        self.provider.claims={'sub':'analyst-sub','role':'admin','groups':['*']}
        analyst=self.login()
        principal=self.session(analyst)
        self.assertEqual(principal['role'],'analyst')
        self.assertEqual(principal['policy']['groups'],['blue'])
        visible=json.loads(self.request('/api/v1/assets',headers={'Cookie':analyst})[2])['items']
        self.assertEqual([a['hostname'] for a in visible],['x'])
        self.assertEqual(self.request('/api/v1/audit',headers={'Cookie':analyst})[0],403)
        self.assertEqual(self.request('/api/v1/identities',headers={'Cookie':analyst})[0],403)
        self.assertEqual(self.request('/api/v1/logout','POST',{},auth)[0],200)
        self.assertEqual(self.request('/api/v1/session',headers={'Cookie':cookie})[0],401)

    def test_oidc_invalid_claims_and_signatures(self):
        now=int(time.time())
        for claims in [{'iss':'https://wrong.example'},{'aud':'wrong'},
                       {'aud':['bastion-qa','other']},{'aud':['bastion-qa','other'],'azp':'wrong'},
                       {'nonce':'wrong'},{'acr':'password-only'},{'acr':None},{'auth_time':now-1000},
                       {'auth_time':None},{'exp':now-1},{'iat':now+120},{'sub':'unknown'}]:
            with self.subTest(claims=claims):
                self.provider.claims=claims
                self.login(False)
        self.provider.claims={}
        # Bypass HTTP rate limiter for cryptographic checks by direct flow API.
        self.provider.bad_signature=True
        self.direct_failure()
        self.provider.bad_signature=False
        self.provider.algorithm='HS256'
        self.direct_failure()
        self.provider.algorithm='RS256'
        self.provider.duplicate_key=True
        self.direct_failure()
        with self.store.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sessions WHERE auth_method='oidc'").fetchone()[0],0)
            self.assertTrue(any('session.oidc.denied' in row[0] for row in db.execute('SELECT body FROM audit')))
            self.assertFalse(any('fixture-secret' in row[0] or 'not-a-bastion-credential' in row[0]
                                 for row in db.execute('SELECT body FROM audit')))

    def direct_failure(self):
        url,browser=self.federation.start()
        query={k:v[0] for k,v in parse_qs(urlsplit(self.authorize(url)).query).items()}
        with self.assertRaises(Problem):
            self.federation.complete(query,browser)

    def test_oidc_state_cookie_pkce_replay_and_expiry(self):
        path,flow=self.flow()
        before=self.provider.token_requests
        self.assertEqual(dict(self.request(path,headers={'Cookie':'bg_oidc_flow=wrong'})[1])['Location'],'/?oidc=failed')
        self.assertEqual(self.provider.token_requests,before)
        query=parse_qs(urlsplit(path).query)
        wrong=urlsplit(path).path+'?'+urlencode({'state':'wrong','code':query['code'][0]})
        self.assertEqual(dict(self.request(wrong,headers={'Cookie':flow})[1])['Location'],'/?oidc=failed')
        result=self.request(path,headers={'Cookie':flow})
        self.assertEqual(dict(result[1])['Location'],'/')
        self.assertEqual(dict(self.request(path,headers={'Cookie':flow})[1])['Location'],'/?oidc=failed')
        url,browser=self.federation.start()
        query={k:v[0] for k,v in parse_qs(urlsplit(self.authorize(url)).query).items()}
        self.federation.flows[query['state']]['verifier']='wrong-verifier'
        with self.assertRaises(Problem):
            self.federation.complete(query,browser)
        with self.assertRaises(Problem):
            self.federation.complete(query,browser)
        url,browser=self.federation.start()
        query={k:v[0] for k,v in parse_qs(urlsplit(self.authorize(url)).query).items()}
        self.federation.flows[query['state']]['expires']=time.monotonic()-1
        with self.assertRaises(Problem):
            self.federation.complete(query,browser)

    def test_signed_policy_activation_rollback_and_revocation(self):
        from bastion.oidc_policy import load_signed,sign_document
        from cryptography.exceptions import InvalidSignature
        envelope=json.loads(self.signed.read_text())
        envelope['policy']['subjects']['analyst-sub']['role']='admin'
        self.signed.write_text(json.dumps(envelope))
        with self.assertRaises(InvalidSignature):
            load_signed(self.signed,self.public)
        cookie=self.login()
        self.provider.claims={'sub':'analyst-sub'}
        analyst=self.login()
        self.provider.claims={}
        p=self.session(cookie)
        people=json.loads(self.request('/api/v1/identities',headers={'Cookie':cookie})[2])['items']
        target=next(x for x in people if x['subject']=='oidc:analyst')
        headers={'Cookie':cookie,'X-CSRF-Token':p['csrf'],'If-Match':str(target['version'])}
        self.assertEqual(self.request(f"/api/v1/identities/{target['id']}/rotate",'POST',{'ttl_seconds':600},headers)[0],409)
        self.assertEqual(self.request(f"/api/v1/identities/{target['id']}/revoke",'POST',{'reason':'QA'},headers)[0],200)
        self.assertEqual(self.request('/api/v1/session',headers={'Cookie':analyst})[0],401)
        self.provider.claims={'sub':'analyst-sub'}
        self.login(False)
        second=copy.deepcopy(self.doc)
        second['revision']=2
        self.signed.write_text(json.dumps(sign_document(second,self.private)))
        document,digest=load_signed(self.signed,self.public)
        from bastion.oidc import Federation,Transport
        newer=Federation(self.store,document,digest,'fixture-secret',self.redirect,Transport(self.provider.context))
        self.server.federation=newer
        self.assertEqual(self.request('/api/v1/session',headers={'Cookie':cookie})[0],401)
        self.login(False)  # Administratively revoked subject is not re-enabled by a signed revision.
        from bastion.oidc_policy import restore_identity
        restore_identity(self.store,document,digest,'oidc:analyst','QA recovery')
        self.login()

        self.provider.claims={}
        self.login()
        with self.assertRaises(ValueError):
            self.provider.federation(self.store,self.redirect,self.doc)
        conflict=copy.deepcopy(second);conflict['max_age']=1000
        with self.assertRaises(ValueError):
            self.provider.federation(self.store,self.redirect,conflict)

    def test_oidc_idle_absolute_and_no_lab_fallback(self):
        cookie=self.login()
        with self.store.tx() as db:
            db.execute("UPDATE sessions SET last_seen=? WHERE auth_method='oidc'",(time.time()-61,))
        self.assertEqual(self.request('/api/v1/session',headers={'Cookie':cookie})[0],401)
        cookie=self.login()
        with self.store.tx() as db:
            db.execute("UPDATE sessions SET expires=? WHERE auth_method='oidc'",(time.time()-1,))
        self.assertEqual(self.request('/api/v1/session',headers={'Cookie':cookie})[0],401)
        cookie=self.login()
        self.server.federation=None
        self.assertEqual(self.request('/api/v1/session',headers={'Cookie':cookie})[0],401)
        self.assertEqual(self.request('/api/v1/assets',headers={'Authorization':'Bearer '+self.lab_token})[0],401)
        self.assertEqual(self.request('/api/v1/session','POST',{'token':self.lab_token})[0],401)
        # Nonfederated tenant keeps Local Lab; only alpha is federation-enforced.
        self.assertEqual(self.request('/api/v1/assets',headers={'Authorization':'Bearer '+self.other})[0],200)

    def test_oidc_privileged_freshness_and_reauth(self):
        self.provider.claims={'auth_time':int(time.time())-400}
        cookie=self.login()
        p=self.session(cookie)
        headers={'Cookie':cookie,'X-CSRF-Token':p['csrf']}
        self.assertEqual(self.request('/api/v1/assets',headers=headers)[0],200)
        status,_,raw=self.request('/api/v1/assets','POST',{'hostname':'denied','os':'Linux'},headers)
        self.assertEqual(status,403)
        self.assertEqual(json.loads(raw)['error_code'],'reauth_required')
        path,flow=self.flow(True)
        self.assertEqual(dict(self.request(path,headers={'Cookie':flow})[1])['Location'],'/?oidc=failed')
        self.provider.claims={}
        path,flow=self.flow(True)
        result=self.request(path,headers={'Cookie':flow})
        self.assertEqual(dict(result[1])['Location'],'/')
        fresh=self.cookie(result[1],'bg_session')
        p=self.session(fresh)
        self.assertEqual(self.request('/api/v1/assets','POST',{'hostname':'fresh','os':'Linux'},
                                      {'Cookie':fresh,'X-CSRF-Token':p['csrf']})[0],200)

    def test_sqlite_v3_upgrade_preserves_lab_data(self):
        # Produce the v0.8 layout from a lab-only schema-4 fixture, then upgrade.
        import sqlite3
        from contextlib import closing
        dbpath=Path(self.tmpdir.name)/'legacy.sqlite'
        old=Store(dbpath)
        token=old.identity('legacy','operator','admin')
        principal=old.authenticate(token)
        with old.tx() as db:
            db.execute('INSERT INTO sessions(token_hash,identity_hash,csrf,expires,id,created_at,last_seen) VALUES(?,?,?,?,?,?,?)',
                       ('legacy-cookie',principal['token_hash'],'csrf',time.time()+300,'legacy-session',1.,1.))
            db.execute('DROP TRIGGER event_delivery')
            db.execute('DROP TRIGGER audit_delivery')
            for table in ('delivery_queue','delivery_target','gateway_collectors'):
                db.execute('DROP TABLE '+table)
            from retention_fixture import remove_v7
            remove_v7(db)
            db.execute('ALTER TABLE events DROP COLUMN envelope_digest')
            db.execute('DELETE FROM schema_version WHERE version>=5')
            db.execute('DROP INDEX identities_oidc_subject')
            for field in ('auth_method','oidc_issuer','oidc_sub'):
                db.execute('ALTER TABLE identities DROP COLUMN '+field)
            for field in ('auth_method','acr','auth_time','idle_seconds','policy_digest'):
                db.execute('ALTER TABLE sessions DROP COLUMN '+field)
            db.execute('DROP TABLE federated_policy')
            db.execute('DELETE FROM schema_version WHERE version=4')
        upgraded=Store(dbpath)
        self.assertIn('.pre-v7-',upgraded.migration_backup)
        self.assertEqual(upgraded.authenticate(token)['auth_method'],'lab')
        with upgraded.connect() as db:
            session=db.execute('SELECT * FROM sessions WHERE id=?',('legacy-session',)).fetchone()
            self.assertEqual(session['auth_method'],'lab')
            self.assertIsNone(session['acr'])
        with closing(sqlite3.connect(upgraded.migration_backup)) as db:
            self.assertEqual(db.execute('SELECT MAX(version) FROM schema_version').fetchone()[0],3)

    def test_oidc_discovery_and_tls(self):
        from bastion.oidc import Transport
        with self.assertRaises(Problem):
            Transport()(self.provider.issuer+'/keys')  # untrusted test CA
        with self.assertRaises(Problem):
            Transport(self.provider.context)(self.provider.issuer+'/redirect')
        for patch in [{'issuer':'https://wrong.example'},{'code_challenge_methods_supported':['plain']},
                      {'token_endpoint':'https://other.example/token'},{'jwks_uri':'http://127.0.0.1/keys'}]:
            self.provider.metadata_patch=patch
            with self.assertRaises(Problem):
                self.provider.federation(self.store,self.redirect,self.doc)


if __name__=='__main__':
    unittest.main()
