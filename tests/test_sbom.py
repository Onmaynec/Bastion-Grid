"""Offline standards subset, reconciliation, provenance and independent review."""
import copy
import json
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import patch

from bastion.core import Problem, Store, canonical, digest, verify
from bastion.sbom import MAX_COMPONENTS, parse_inventory
from test_core import CoreTests
from test_http import HttpTests

PACKAGE='pkg:pypi/bastion-demo'


def stamp(seconds):
    return datetime.fromtimestamp(seconds,timezone.utc).isoformat(timespec='microseconds')


def cdx(*versions, package=PACKAGE):
    return {'bomFormat':'CycloneDX','specVersion':'1.7','version':1,
            'components':[{'type':'library','name':'bastion-demo','version':v,
                           'purl':package+'@'+v,'bom-ref':f'ref-{i}'} for i,v in enumerate(versions)]}


def spdx(*versions, package=PACKAGE):
    return {'spdxVersion':'SPDX-2.3','dataLicense':'CC0-1.0','SPDXID':'SPDXRef-DOCUMENT',
            'name':'lab','documentNamespace':'https://example.invalid/lab/sbom',
            'creationInfo':{'created':'2026-11-28T00:00:00Z','creators':['Tool: lab-fixture']},
            'packages':[{'SPDXID':f'SPDXRef-Package-{i}','name':'bastion-demo','versionInfo':v,
                         'downloadLocation':'NOASSERTION','filesAnalyzed':False,
                         'externalRefs':[{'referenceCategory':'PACKAGE-MANAGER','referenceType':'purl',
                                          'referenceLocator':package+'@'+v}]} for i,v in enumerate(versions)]}


def feed_fixture(now,revision='lab-cve-1'):
    return {'revision':revision,'issued_at':stamp(now-7200),
            'entries':[{'vulnerability_id':'LAB-SBOM-001','package':PACKAGE,'title':'Синтетическая находка',
                        'severity':'high','affected_versions':['1.0','1.1'],'fixed_versions':['2.0','2.1']}]}


class SBOMTests(CoreTests):
    def setUp(self):
        super().setUp()
        self.now=time.time()
        self.sbom=self.s.posture.sbom
        self.mapping_body={'namespace':'cmdb-lab','external_id':'host-01','asset_id':self.asset['id']}
        self.mapping=self.sbom.register_mapping(self.admin,self.mapping_body)
        self.feed_body=feed_fixture(self.now)
        self.feed=self.sbom.register_feed(self.admin,self.feed_body)

    def payload(self,n,document,*,observed=None,source='scanner-a',**changes):
        return {'mapping_id':self.mapping['id'],'feed_id':self.feed['id'],'source':source,
                'scan_id':str(n),'observed_at':stamp(self.now-3600+n if observed is None else observed),
                'document':document,**changes}

    def scan(self,n,document,**kwargs):
        return self.sbom.import_scan(self.admin,self.payload(n,document,**kwargs))

    def finding(self):
        findings=self.s.posture.list(self.admin)['items']
        self.assertEqual(len(findings),1)
        return findings[0]

    def workflow(self,f,status,p=None,**extra):
        return self.s.posture.update(p or self.admin,f['id'],{'status':status,'owner':'analyst',
            'due_date':'2099-01-01','reason':'Проверка',**extra},f['version'])

    def planned(self):
        self.scan(1,cdx('1.0'))
        return self.workflow(self.finding(),'remediation_planned')

    def candidate(self):
        self.planned()
        result=self.scan(2,spdx('2.0'),observed=time.time()+1)
        f=self.finding()
        self.assertEqual(result['fixed_candidates'],[f['id']])
        return f,result['id']

    def evidence_for(self,case=None,actor=None):
        return self.s.evidence(actor or self.p['analyst'],
                               {'case_id':(case or self.case())['id'],'name':'recheck','content':'Reviewed fixture result'})

    def assert_code(self,code,operation):
        with self.assertRaises(Problem) as e:
            operation()
        self.assertEqual(e.exception.code,code)

    def test_sbom_parse_formats_and_nested_components(self):
        doc=cdx('1.0')
        doc['components'][0]['components']=cdx('2.0')['components']
        doc['components'][0]['components'][0]['bom-ref']='nested'
        doc['metadata']={'component':{'name':'project','components':cdx('2.1')['components']}}
        doc['metadata']['component']['components'][0]['bom-ref']='metadata-nested'
        self.assertEqual([x['version'] for x in parse_inventory(doc)[1]],['1.0','2.0','2.1'])
        self.assertEqual(parse_inventory(cdx('1.0','2.0'))[1],parse_inventory(spdx('1.0','2.0'))[1])
        for version in ('1.5','1.6','1.7'):
            self.assertEqual(parse_inventory(cdx('1.0')|{'specVersion':version})[0],'cyclonedx-'+version)
        self.assertEqual(len(parse_inventory(cdx('1.0','1.0'))[1]),1)
        self.assertEqual(parse_inventory(cdx())[1],[])

    def test_sbom_reject_ambiguous_and_unsupported_documents(self):
        mutations=[
            cdx('1.0')|{'specVersion':'9.9'},cdx('1.0')|{'spdxVersion':'SPDX-2.3'},
            cdx('1.0',package=PACKAGE+'?arch=x'),cdx('1.0',package='pkg:nuget/Demo'),
            cdx('1.0',package='pkg:pypi/Bastion_Demo'),
            cdx('1.0')|{'components':[{'name':'missing-purl','version':'1.0'}]},
            cdx('1.0')|{'components':[cdx('1.0')['components'][0]]*2},
            spdx('1.0')|{'packages':[spdx('1.0')['packages'][0]|{'externalRefs':[]}]},
            cdx(*['1.0']*(MAX_COMPONENTS+1))]
        mismatch=cdx('1.0');mismatch['components'][0]['version']='2.0';mutations.append(mismatch)
        for doc in mutations:
            with self.subTest(doc=str(doc)[:100]):
                with self.assertRaises(Problem):parse_inventory(doc)
        before=self.s.export(self.admin)
        self.assert_code('payload_size',lambda:self.scan(1,cdx('1.0')|{'unused':'x'*262144}))
        self.assertEqual(self.s.export(self.admin),before)

    def test_sbom_cmdb_fixture_immutable_idempotent_and_isolated(self):
        before=self.s.export(self.admin)
        self.assertEqual(self.sbom.register_mapping(self.admin,self.mapping_body),self.mapping)
        self.assertEqual(self.sbom.register_feed(self.admin,self.feed_body),self.feed)
        self.assertEqual(self.s.export(self.admin),before)
        second=self.s.create_asset(self.admin,{'hostname':'another','os':'Linux'})
        self.assert_code('mapping_conflict',lambda:self.sbom.register_mapping(self.admin,self.mapping_body|{'asset_id':second['id']}))
        changed=copy.deepcopy(self.feed_body);changed['entries'][0]['title']='different'
        self.assert_code('idempotency_conflict',lambda:self.sbom.register_feed(self.admin,changed))
        self.assert_code('not_found',lambda:self.sbom.record(self.p['other'],'feeds',self.feed['id']))
        self.assert_code('not_found',lambda:self.sbom.import_scan(self.p['other'],self.payload(1,cdx('1.0'))))
        self.assert_code('forbidden',lambda:self.sbom.list_records(self.p['analyst'],'cmdb'))
        self.assertEqual(self.sbom.list_records(self.p['other'],'cmdb')['items'],[])
        self.assertNotIn('fixture',self.sbom.list_records(self.admin,'feeds')['items'][0])

    def test_sbom_exact_match_and_repeated_cross_format_observation(self):
        first=self.scan(1,cdx('1.0'))
        f=self.finding()
        self.assertEqual(first['created'],[f['id']])
        f=self.workflow(f,'investigating')
        second=self.scan(2,spdx('1.1'))
        updated=self.finding()
        self.assertEqual(second['updated'],[f['id']])
        self.assertEqual((updated['id'],updated['status'],updated['owner'],updated['component_version']),
                         (f['id'],'investigating','analyst','1.1'))
        self.assertEqual(updated['version'],f['version']+1)
        self.assertEqual(updated['observation_sha256'],digest(updated['observation']))
        scan=self.sbom.record(self.admin,'scans',second['id'])
        self.assertEqual(scan['document_sha256'],digest(spdx('1.1')))
        self.assertEqual(scan['feed_sha256'],self.feed['feed_sha256'])
        # Same display name in a different ecosystem is not a match.
        third=self.scan(3,cdx('1.0',package='pkg:npm/bastion-demo'))
        self.assertEqual(third['created'],[])
        self.assertEqual(third['not_observed'],[f['id']])
        self.assertTrue(verify(self.s.export(self.admin))['valid'])

    def test_sbom_concurrent_duplicate_restart_stale_and_conflicting_replay(self):
        payload=self.payload(1,cdx('1.0'))
        with ThreadPoolExecutor(max_workers=4) as pool:
            receipts=list(pool.map(lambda _:self.sbom.import_scan(self.admin,payload),range(4)))
        self.assertEqual(sum(not r['duplicate'] for r in receipts),1)
        self.assertEqual(len({r['id'] for r in receipts}),1)
        self.scan(2,cdx('1.1'))
        before=self.s.export(self.admin)
        self.assertTrue(Store(self.path).posture.sbom.import_scan(self.admin,payload)['duplicate'])
        self.assert_code('idempotency_conflict',lambda:self.sbom.import_scan(self.admin,payload|{'document':cdx('2.0')}))
        self.assert_code('stale_scan',lambda:self.scan(0,cdx('1.0')))
        self.assert_code('stale_scan',lambda:self.scan(3,cdx('1.0'),observed=self.now-3600+2))
        self.assertEqual(self.s.export(self.admin),before)

    def test_sbom_absence_unknown_mixed_versions_and_no_auto_fix(self):
        self.planned()
        f=self.finding()
        for index,(doc,key) in enumerate([(cdx(),'not_observed'),(cdx('9.9'),'unknown'),
                           (cdx('2.0','9.9'),'unknown'),(cdx('2.0','1.0'),'updated'),(cdx('2.0','2.1'),'fixed_candidates')],2):
            receipt=self.scan(index,doc)
            self.assertIn(f['id'],receipt[key])
            self.assertEqual(self.finding()['status'],'remediation_planned')
        self.assertEqual(self.finding()['observation']['state'],'fixed_candidate')
        self.assertIsNone(self.finding()['fix_confirmation'])

    def test_sbom_feed_revision_freshness_and_validation(self):
        self.scan(1,cdx('1.0'))
        f=self.finding()
        updated=self.sbom.register_feed(self.admin,feed_fixture(self.now,'lab-cve-2'))
        self.assertEqual(self.scan(2,cdx('2.0'),feed_id=updated['id'])['unknown'],[f['id']])
        stale=feed_fixture(self.now,'stale');stale['issued_at']=stamp(self.now-40*86400)
        old=self.sbom.register_feed(self.admin,stale)
        result=self.scan(3,cdx('1.0'),feed_id=old['id'])
        self.assertFalse(result['feed_fresh'])
        self.assertEqual(self.scan(4,cdx('2.0'),feed_id=old['id'])['unknown'],[f['id']])
        malformed=feed_fixture(self.now,'bad');malformed['entries'][0]['fixed_versions']=['1.0']
        self.assert_code('invalid_feed',lambda:self.sbom.register_feed(self.admin,malformed))
        self.assert_code('invalid_time',lambda:self.scan(5,cdx('2.0'),observed=self.now+3600))

    def test_sbom_confirm_independent_review_and_reopen(self):
        f,scan_id=self.candidate()
        evidence=self.evidence_for()
        self.assert_code('independent_review_required',lambda:self.workflow(f,'fixed',self.admin,evidence_id=evidence['id'],verification_scan_id=scan_id))
        self.assert_code('missing_scan',lambda:self.workflow(f,'fixed',self.p['lead1'],evidence_id=evidence['id']))
        self.assert_code('fix_unconfirmed',lambda:self.workflow(f,'fixed',self.p['lead1'],evidence_id=evidence['id'],verification_scan_id=f['last_affected_scan_id']))
        fixed=self.workflow(f,'fixed',self.p['lead1'],evidence_id=evidence['id'],verification_scan_id=scan_id)
        self.assertEqual(fixed['status'],'fixed')
        self.assertEqual(fixed['fix_confirmation']['reviewed_by'],'lead1')
        self.assertEqual(fixed['fix_confirmation']['document_sha256'],digest(spdx('2.0')))
        self.assertEqual(fixed['fix_confirmation']['evidence_sha256'],evidence['sha256'])
        receipt=self.scan(3,cdx('1.1'),observed=time.time()+2)
        actual=self.finding()
        self.assertEqual(receipt['reopened'],[fixed['id']])
        self.assertEqual(actual['status'],'investigating')
        self.assertIsNone(actual['fix_confirmation'])
        self.assertIn(fixed['fix_confirmation'],[entry.get('fix_confirmation') for entry in actual['history']])
        self.assertTrue(verify(self.s.export(self.admin))['valid'])

    def test_sbom_confirmation_requires_fresh_scan_after_plan_and_evidence(self):
        # A scan before the plan cannot prove its completion.
        self.planned()
        old=self.scan(2,cdx('2.0'))
        evidence=self.evidence_for()
        self.assert_code('stale_scan',lambda:self.workflow(self.finding(),'fixed',self.p['lead1'],
                            evidence_id=evidence['id'],verification_scan_id=old['id']))
        current=self.scan(3,cdx('2.0'),observed=time.time()+1)
        same=self.evidence_for(actor=self.admin)
        self.assert_code('missing_evidence',lambda:self.workflow(self.finding(),'fixed',self.p['lead1'],
                            evidence_id=same['id'],verification_scan_id=current['id']))
        # A new affected or unknown observation invalidates the old candidate.
        self.scan(4,cdx('9.9'),observed=time.time()+2)
        self.assert_code('fix_unconfirmed',lambda:self.workflow(self.finding(),'fixed',self.p['lead1'],
                            evidence_id=evidence['id'],verification_scan_id=current['id']))

    def test_sbom_tampered_provenance_blocks_review(self):
        f,scan_id=self.candidate()
        e=self.evidence_for()
        for route,kind,object_id,key in [('scans','posture_scan',scan_id,'document_sha256'),
             ('feeds','posture_feed',self.feed['id'],'feed_sha256'),
             ('cmdb','posture_cmdb',self.mapping['id'],'mapping_sha256'),
             ('scans','posture_scan',f['last_affected_scan_id'],'document_sha256')]:
            obj=self.sbom.record(self.admin,route,object_id)
            with self.s.tx() as db:
                db.execute('UPDATE objects SET body=? WHERE tenant=? AND kind=? AND id=?',
                           (canonical(obj|{key:'0'*64}),'a',kind,object_id))
            self.assert_code('provenance_error',lambda:self.workflow(f,'fixed',self.p['lead1'],
                                    evidence_id=e['id'],verification_scan_id=scan_id))
            with self.s.tx() as db:
                db.execute('UPDATE objects SET body=? WHERE tenant=? AND kind=? AND id=?',
                           (canonical(obj),'a',kind,object_id))
        with self.s.tx() as db:
            db.execute('UPDATE objects SET body=? WHERE tenant=? AND kind=? AND id=?',
                       (canonical(e|{'content_base64':'dGFtcGVy'}),'a','evidence',e['id']))
        self.assert_code('provenance_error',lambda:self.workflow(f,'fixed',self.p['lead1'],
                                    evidence_id=e['id'],verification_scan_id=scan_id))

    def test_sbom_reconciliation_limit_atomic_and_manual_compatibility(self):
        manual={'source':'legacy','observed_at':stamp(self.now),'findings':[
            {'external_id':'manual-1','asset_id':self.asset['id'],'title':'Manual','vulnerability_id':'LAB-SBOM-001',
             'component':'bastion-demo','component_version':'1.0','severity':'low'}]}
        before_manual=self.s.posture.ingest(self.admin,manual)['created'][0]
        feed=feed_fixture(self.now,'two');feed['entries'].append(feed['entries'][0]|{'vulnerability_id':'LAB-SBOM-002'})
        new=self.sbom.register_feed(self.admin,feed)
        before=self.s.export(self.admin)
        with patch('bastion.sbom.MAX_TRACKED',1):
            self.assert_code('reconciliation_limit',lambda:self.scan(1,cdx('1.0'),feed_id=new['id']))
        self.assertEqual(self.s.export(self.admin),before)
        self.scan(1,cdx('1.0'),feed_id=new['id'])
        self.assertEqual(len(self.s.posture.list(self.admin)['items']),3)
        self.assertEqual(next(f for f in self.s.posture.list(self.admin)['items'] if f['id']==before_manual)['version'],1)

    def test_sbom_scope_stale_version_and_page(self):
        self.scan(1,cdx('1.0'))
        f=self.finding()
        scoped=self.s.authenticate(self.s.access.issue(self.admin,{'subject':'scoped-admin','role':'admin','ttl_seconds':300,
                  'policy':{'groups':['not-lab'],'max_sensitivity':'internal','assigned_only':False}})['token'])
        self.assert_code('forbidden',lambda:self.sbom.import_scan(scoped,self.payload(2,cdx('2.0'))))
        self.assertEqual(self.s.posture.list(scoped)['items'],[])
        self.scan(2,cdx('1.1'))
        self.assert_code('version_conflict',lambda:self.workflow(f,'investigating'))
        first=self.sbom.list_records(self.admin,'scans',limit=1)
        self.assertIsNotNone(first['next_cursor'])
        self.assertNotIn('document',first['items'][0])
        last=self.sbom.list_records(self.admin,'scans',after=first['next_cursor'],limit=1)
        self.assertIsNone(last['next_cursor'])
        self.assertNotEqual(first['items'][0]['id'],last['items'][0]['id'])


class SBOMHttpTests(HttpTests):
    def test_sbom_http_routes_and_csrf(self):
        h=self.login()
        status,_,raw=self.request('/api/v1/assets','POST',{'hostname':'http','os':'Linux'},h)
        self.assertEqual(status,200)
        asset=json.loads(raw)
        mapping={'namespace':'lab','external_id':'http','asset_id':asset['id']}
        self.assertEqual(self.request('/api/v1/posture/cmdb','POST',mapping,{'Cookie':h['Cookie']})[0],403)
        self.assertEqual(self.request('/api/v1/posture/cmdb')[0],401)
        status,_,raw=self.request('/api/v1/posture/cmdb','POST',mapping,h)
        self.assertEqual(status,200)
        mid=json.loads(raw)['id']
        now=time.time()
        status,_,raw=self.request('/api/v1/posture/feeds','POST',feed_fixture(now),h)
        self.assertEqual(status,200)
        fid=json.loads(raw)['id']
        payload={'mapping_id':mid,'feed_id':fid,'source':'http','scan_id':'1','observed_at':stamp(now),'document':cdx('1.0')}
        status,_,raw=self.request('/api/v1/posture/scans','POST',payload,h)
        self.assertEqual(status,200)
        sid=json.loads(raw)['id']
        for route,object_id in [('cmdb',mid),('feeds',fid),('scans',sid)]:
            status,_,raw=self.request('/api/v1/posture/'+route+'?limit=1',headers=h)
            self.assertEqual(status,200)
            self.assertEqual(json.loads(raw)['items'][0]['id'],object_id)
            status,_,raw=self.request('/api/v1/posture/'+route+'/'+object_id,headers=h)
            self.assertEqual(status,200)
            self.assertEqual(json.loads(raw)['id'],object_id)
        self.assertEqual(self.request('/api/v1/posture/scans?limit=51',headers=h)[0],400)
        self.assertEqual(self.request('/api/v1/posture/scans','POST',payload|{'tenant_id':'other'},h)[0],400)
        self.assertEqual(self.request('/api/v1/posture/scans/'+'missing',headers=h)[0],404)


def load_tests(loader,tests,pattern):
    return unittest.TestSuite(cls(name) for cls in (SBOMTests,SBOMHttpTests)
                             for name in cls.__dict__ if name.startswith('test_'))
