import tempfile
import unittest
from pathlib import Path
from bastion.core import Store, Problem


class PaginationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name)/'db.sqlite')
        self.admin = self.store.authenticate(self.store.identity('a','admin','admin'))
        self.other = self.store.authenticate(self.store.identity('b','admin','admin'))

    def test_all_pages_and_scope(self):
        with self.store.tx() as db:
            for index in range(515):
                obj = self.store.base(self.admin,hostname=f'host-{index}',os='Linux',
                                      group='lab' if index%2==0 else 'other',sensitivity='internal',criticality=3)
                self.store.put(db,self.admin,'assets',obj,'asset.created')
            self.store.put(db,self.other,'assets',self.store.base(self.other,hostname='other-tenant',os='Linux',
                           group='lab',sensitivity='internal',criticality=3),'asset.created')
        first = self.store.collection(self.admin,'assets')
        self.assertEqual(len(first['items']),500)
        second = self.store.collection(self.admin,'assets',first['next_cursor'])
        self.assertEqual(len(second['items']),15)
        self.assertIsNone(second['next_cursor'])
        self.assertEqual(len({x['id'] for x in first['items']+second['items']}),515)
        scoped = self.store.access.issue(self.admin,{'subject':'restricted','role':'analyst','ttl_seconds':300,
                            'policy':{'groups':['lab'],'max_sensitivity':'internal','assigned_only':False}})
        principal = self.store.authenticate(scoped['token'])
        cursor, items = None,[]
        while True:
            page = self.store.collection(principal,'assets',cursor,37)
            items.extend(page['items'])
            cursor = page['next_cursor']
            if cursor is None: break
        self.assertEqual(len(items),258)
        self.assertTrue(all(x['group']=='lab' and x['tenant_id']=='a' for x in items))
        self.assertEqual(len(self.store.collection(self.other,'assets')['items']),1)
        audit = self.store.collection(self.admin,'audit',0,20)
        more = self.store.collection(self.admin,'audit',audit['next_cursor'],20)
        self.assertLess(audit['items'][-1]['seq'],more['items'][0]['seq'])
        with self.assertRaises(Problem):
            self.store.collection(self.admin,'assets',limit=501)
        for after in [-1,'bad',2**63]:
            with self.assertRaises(Problem):
                self.store.collection(self.admin,'audit',after)

    def test_findings_priority_pages(self):
        asset = self.store.create_asset(self.admin,{'hostname':'lab','os':'Linux','criticality':5})
        for index,severity in enumerate(['low','critical','high','medium','critical']):
            self.store.posture.ingest(self.admin,{'source':'manual','observed_at':'2026-11-14T07:00:00Z',
                   'findings':[{'external_id':str(index),'asset_id':asset['id'],'title':'fixture','component':'demo',
                                'component_version':'1','vulnerability_id':'LAB-1','severity':severity}]})
        items,cursor = [],''
        while cursor is not None:
            page = self.store.posture.list(self.admin,cursor,2)
            items.extend(page['items'])
            cursor = page['next_cursor']
        self.assertEqual([x['priority_score'] for x in items],[100,100,75,40,15])
        self.assertEqual(len({x['id'] for x in items}),5)

    def test_identity_pages(self):
        for i in range(4):
            self.store.identity('a','reader-'+str(i),'auditor')
        items,cursor = [],''
        while cursor is not None:
            page = self.store.access.list_identities(self.admin,cursor,2)
            items.extend(page['items'])
            cursor = page['next_cursor']
        self.assertEqual(len(items),5)
        self.assertEqual(len({x['id'] for x in items}),5)
        self.assertTrue(all('token_hash' not in x for x in items))
