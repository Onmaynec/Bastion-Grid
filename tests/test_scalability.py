"""Regression budgets and correctness for batched detection and scoped reads."""
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from bastion.core import DETECTION_BATCH, Problem, Store, verify
from bastion.query import READ_WINDOW
from tools.benchmark_scalability import TraceStore


class ScalabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)/'data.sqlite'
        self.s = TraceStore(self.path)
        self.admin = self.principal('alpha', 'admin', 'admin')
        self.lead = self.principal('alpha', 'lead', 'lead')
        self.other = self.principal('beta', 'admin', 'admin')
        self.asset = self.s.create_asset(self.admin, {'hostname':'visible','os':'Linux','group':'allowed'})
        self.hidden = self.s.create_asset(self.admin, {'hostname':'hidden','os':'Linux','group':'hidden'})
        self.foreign = self.s.create_asset(self.other, {'hostname':'foreign','os':'Linux','group':'allowed'})

    def principal(self, tenant, subject, role):
        return self.s.authenticate(self.s.identity(tenant, subject, role))

    def scoped(self, assigned=False):
        result = self.s.access.issue(self.admin, {'subject':'reader','role':'analyst','ttl_seconds':3600,
            'policy':{'groups':['allowed'],'max_sensitivity':'internal','assigned_only':assigned}})
        return self.s.authenticate(result['token'])

    def rule(self, name='match', admin=None, lead=None, publish=True):
        admin = admin or self.admin
        rule = self.s.rule(admin, {'name':name,'field':'event_type','operator':'eq','value':'heartbeat'})
        return self.s.publish(lead or self.lead, rule['id'], rule['version']) if publish else rule

    def enqueue(self, n, *, p=None, asset=None, offset=0):
        p = p or self.admin
        asset = asset or self.asset
        sequences = []
        events = [{'event_id':str(i+offset),'source_id':'source','asset_id':asset['id'],
                   'event_time':'2026-11-28T00:00:00Z','schema_version':1,
                   'attributes':{'event_type':'heartbeat'}} for i in range(n)]
        for start in range(0,n,100):
            sequences.extend(self.s.ingest(p, {'events':events[start:start+100]})['accepted'])
        return sequences

    def ordered_alerts(self, p):
        alerts = {x['id']:x for x in self.s.list(p,'alerts')}
        return [alerts[a['body']['resource']] for a in self.s.list(p,'audit')
                if a['body']['action']=='alert.created']

    def test_batch_reads_rules_once_and_keeps_order(self):
        rule = self.rule()
        self.rule('draft', publish=False)
        sequences = self.enqueue(DETECTION_BATCH*2+1)
        completed, metrics = self.s.measure(self.s.process)
        self.assertEqual(completed, len(sequences))
        self.assertEqual(metrics['rule_reads'],3)
        self.assertEqual(metrics['write_transactions'],3)
        ordered = self.ordered_alerts(self.admin)
        self.assertEqual([x['event_seq'] for x in ordered], sequences)
        self.assertEqual({x['rule_id'] for x in ordered}, {rule['id']})
        self.assertTrue(verify(self.s.export(self.admin))['valid'])

    def test_batch_cache_fresh_after_publish_between_commits(self):
        first = self.rule()
        draft = self.rule('new-rule', publish=False)
        sequences = self.enqueue(DETECTION_BATCH+1)
        original = self.s.tx
        commits = 0

        @contextmanager
        def tx():
            nonlocal commits
            with original() as db:
                yield db
            commits += 1
            if commits == 1:
                Store(self.path).publish(self.lead, draft['id'], draft['version'])

        with patch.object(self.s,'tx',side_effect=tx):
            self.assertEqual(self.s.process(),len(sequences))
        alerts = self.s.list(self.admin,'alerts')
        self.assertEqual({a['event_seq'] for a in alerts if a['rule_id']==first['id']},set(sequences))
        self.assertEqual([a['event_seq'] for a in alerts if a['rule_id']==draft['id']],[sequences[-1]])

    def test_batch_cache_isolated_by_tenant_and_round_robin(self):
        first = self.rule('alpha-rule')
        second = self.rule('beta-rule',self.other,self.principal('beta','lead','lead'))
        alpha = self.enqueue(5)
        beta = self.enqueue(3,p=self.other,asset=self.foreign)
        self.assertEqual(self.s.process(limit=2),2)
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.admin)],alpha[:1])
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.other)],beta[:1])
        self.assertEqual(self.s.process(),6)
        for p, sequences, rule in [(self.admin,alpha,first),(self.other,beta,second)]:
            alerts = self.ordered_alerts(p)
            self.assertEqual([a['event_seq'] for a in alerts],sequences)
            self.assertEqual({a['rule_id'] for a in alerts},{rule['id']})

    def test_storage_failure_rolls_back_current_batch(self):
        self.rule()
        sequences = self.enqueue(DETECTION_BATCH+2)
        original = self.s.detect_event
        def fail(db,row,**kwargs):
            original(db,row,**kwargs)
            if row['seq']==sequences[-1]:
                raise sqlite3.OperationalError('storage failure after effect')
        with patch.object(self.s,'detect_event',side_effect=fail):
            with self.assertRaises(sqlite3.OperationalError):
                self.s.process()
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.admin)],sequences[:DETECTION_BATCH])
        health = self.s.telemetry.health(self.admin)['counts']
        self.assertEqual((health['pending'],health['retry'],health['dead']),(2,0,0))
        self.assertEqual(self.s.process(),2)
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.admin)],sequences)
        self.assertTrue(verify(self.s.export(self.admin))['valid'])

    def test_batch_stop_commits_completed_event_only(self):
        self.rule()
        sequences = self.enqueue(DETECTION_BATCH+1)
        stop=threading.Event()
        original=self.s.detect_event
        def stop_after(db,row,**kwargs):
            original(db,row,**kwargs)
            stop.set()
        with patch.object(self.s,'detect_event',side_effect=stop_after):
            self.assertEqual(self.s.process(stop=stop),1)
            self.assertEqual(self.s.process(stop=stop),0)
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.admin)],sequences[:1])
        stop.clear()
        self.assertEqual(self.s.process(stop=stop),len(sequences)-1)
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.admin)],sequences)

    def test_concurrent_batches_do_not_duplicate_or_reorder(self):
        self.rule()
        sequences=self.enqueue(DETECTION_BATCH*3+1)
        barrier=threading.Barrier(4)
        def run(_):
            barrier.wait(timeout=10)
            return self.s.process(limit=100)
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(run,range(4))),len(sequences))
        self.assertEqual([a['event_seq'] for a in self.ordered_alerts(self.admin)],sequences)
        self.assertTrue(verify(self.s.export(self.admin))['valid'])

    def test_search_window_budget_hidden_prefix_and_cursor(self):
        principal=self.scoped()
        self.enqueue(READ_WINDOW*2+5,asset=self.hidden)
        visible=self.enqueue(7,offset=1000)
        self.enqueue(3,p=self.other,asset=self.foreign)
        result, metrics=self.s.measure(lambda:self.s.search(principal,{'limit':3,'event_type':'heartbeat'}))
        self.assertEqual([r['sequence'] for r in result['items']],visible[:3])
        self.assertEqual(result['next_cursor'],visible[2])
        self.assertEqual(metrics['reference_reads'],3)
        second=self.s.search(principal,{'limit':3,'after':result['next_cursor']})
        last=self.s.search(principal,{'limit':3,'after':second['next_cursor']})
        self.assertEqual([r['sequence'] for r in second['items']+last['items']],visible[3:])
        self.assertIsNone(last['next_cursor'])
        self.assertEqual(self.s.search(principal,{'asset_id':self.hidden['id']})['items'],[])
        self.assertEqual(self.s.search(principal,{'asset_id':self.foreign['id']})['items'],[])
        with self.assertRaises(Problem):
            self.s.search(principal,{'after':2**63})

    def test_nested_scope_windows_match_single_object_checks(self):
        principal=self.scoped(assigned=True)
        restricted=self.s.create_asset(self.admin, {'hostname':'restricted','os':'Linux','group':'allowed','sensitivity':'restricted'})
        # Deterministic local objects: invisible prefix exceeds a full window.
        expected = {kind:[] for kind in ('alerts','cases','responses','evidence','findings')}
        with self.s.tx() as db:
            for i in range(READ_WINDOW+9):
                suffix=f'{i:04d}'
                asset = (self.hidden if i<READ_WINDOW else
                         [self.asset,self.asset,restricted,self.foreign,self.asset,self.asset,self.asset,self.asset,self.asset][i-READ_WINDOW])
                owner = 'reader' if i%2==0 else 'someone'
                records = [
                    ('alerts', self.s.base(self.admin,asset_id=asset['id'],severity='high',status='open')|{'id':'a'+suffix}),
                    ('cases', self.s.base(self.admin,alert_id='a'+suffix,owner=owner,status='NEW')|{'id':'c'+suffix}),
                    ('responses', self.s.base(self.admin,case_id='c'+suffix,status='PENDING_APPROVAL',expires_at=time.time()+300)|{'id':'r'+suffix}),
                    ('evidence', self.s.base(self.admin,case_id='c'+suffix)|{'id':'e'+suffix}),
                    ('findings', self.s.base(self.admin,asset_id=asset['id'],owner=owner,severity='high',due_date=None,status='open')|{'id':'f'+suffix}),
                ]
                for kind, obj in records:
                    self.s.put(db,self.admin,kind,obj,'fixture.created')
                    if asset==self.asset and (kind=='alerts' or owner=='reader'):
                        expected[kind].append(obj['id'])
            # A foreign case with an otherwise visible chain is not resolved.
            self.s.put(db,self.other,'cases',self.s.base(self.other,alert_id='a0128',owner='reader')|{'id':'foreign-case'},'fixture.created')
            self.s.put(db,self.admin,'responses',self.s.base(self.admin,case_id='foreign-case',status='PENDING_APPROVAL',expires_at=time.time()+300)|{'id':'z-foreign'},'fixture.created')
        for kind in ('alerts','cases','responses','evidence'):
            page, stats=self.s.measure(lambda:self.s.collection(principal,kind,limit=500))
            self.assertEqual([x['id'] for x in page['items']],expected[kind],kind)
            self.assertLessEqual(stats['reference_reads'],6,kind)
            with self.s.read(principal) as db:
                for obj in self.s.list(self.admin,kind):
                    self.assertEqual(self.s.visible(db,principal,kind,obj),obj['id'] in expected[kind],kind)
            pages=[];cursor=None
            while True:
                result=self.s.collection(principal,kind,after=cursor,limit=2)
                pages.extend(x['id'] for x in result['items'])
                cursor=result['next_cursor']
                if cursor is None:
                    break
            self.assertEqual(pages,expected[kind])
        findings,stats=self.s.measure(lambda:self.s.posture.list(principal,limit=500))
        self.assertEqual([x['id'] for x in findings['items']],expected['findings'])
        self.assertLessEqual(stats['reference_reads'],2)
        counts=self.s.overview(principal)['counts']
        self.assertEqual(counts,{'assets':1,'alerts':len(expected['alerts']),
                                'open_cases':len(expected['cases']),'pending_responses':len(expected['responses'])})

    def test_visibility_uses_one_snapshot_but_not_cross_request_cache(self):
        p=self.scoped()
        with self.s.tx() as db:
            for i in range(READ_WINDOW+1):
                obj=self.s.base(self.admin,asset_id=self.asset['id'])|{'id':f'a{i:04d}'}
                self.s.put(db,self.admin,'alerts',obj,'fixture.created')
        with self.s.read(p) as db:
            rows=self.s.scoped_objects(db,p,'alerts')
            next(rows)
            with self.s.tx() as write:
                asset=self.s.raw_object(write,'alpha','assets',self.asset['id'])
                self.s.put(write,self.admin,'assets',asset|{'group':'hidden','version':asset['version']+1},'fixture.scope_updated')
            self.assertEqual(len(list(rows)),READ_WINDOW)
        self.assertEqual(self.s.collection(p,'alerts')['items'],[])
