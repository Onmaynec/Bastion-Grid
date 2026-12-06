"""Conservative opt-in retention, integrity, transaction and limit regressions."""
import json
import sqlite3
import time
import tempfile
import unittest
import subprocess
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import patch

from bastion.core import Store, Problem, verify
from bastion.backup import backup_file
from bastion.outbox import Dispatcher, JournalBroker
from bastion.retention import load_archive
from bastion.operations import MIB


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/'core.sqlite3'
        self.s=Store(self.path,max_stored_events=1000,max_event_bytes=MIB)
        self.p=self.s.authenticate(self.s.identity('a','operator','admin'))
        self.asset=self.s.create_asset(self.p,{'hostname':'managed','os':'Linux'})
        self.r=self.s.retention
        self.broker=JournalBroker(self.root/'broker.sqlite','a')
        self.dispatcher=Dispatcher(self.s,'a',self.broker)

    def e(self,i,**kw):
        return {'event_id':str(i),'source_id':'retention-qa','asset_id':self.asset['id'],
                'event_time':'2026-11-28T00:00:00Z','schema_version':1,'attributes':{'event_type':'routine'}}|kw

    def policy(self,version=0,events=1,audit=1):
        return self.r.configure(self.p,events_days=events,audit_delivery_days=audit,version=version,reason='test policy')

    def accept(self,events,*,process=True,deliver=True,old=True):
        seqs=self.s.ingest(self.p,{'events':events})['accepted']
        if process:self.s.process(1000)
        if old:
            with self.s.tx() as db:
                db.execute("UPDATE events SET accepted_at=? WHERE tenant='a' AND seq IN ("+','.join('?' for _ in seqs)+")",
                           (time.time()-172800,*seqs))
        if deliver:self.dispatcher.run(1000)
        return seqs

    def archived(self,stream='event',name='archive.json',limit=100):
        path=self.root/name
        result=self.r.archive(self.p,stream,path,limit)
        return path,result

    def assert_code(self,code,call):
        with self.assertRaises(Problem) as failure:call()
        self.assertEqual(failure.exception.code,code)

    def hold(self,scope,resource,version=0,active=True):
        return self.r.hold(self.p,scope,str(resource),active=active,version=version,reason='case hold')

    def test_retention_opt_in_policy_version_and_permissions(self):
        self.accept([self.e(1)])
        self.assertEqual(self.r.status(self.p)['policy']['version'],0)
        self.assertEqual(self.r.plan(self.p,'event')['row_count'],0)
        self.assert_code('nothing_to_archive',lambda:self.archived())
        before=self.s.export(self.p)
        self.assert_code('validation_error',lambda:self.policy(events=-1))
        self.assertEqual(self.s.export(self.p),before)
        self.policy()
        self.assert_code('version_conflict',lambda:self.policy())
        auditor=self.s.authenticate(self.s.identity('a','auditor','auditor'))
        self.assert_code('forbidden',lambda:self.r.plan(auditor,'event'))
        self.assert_code('forbidden',lambda:self.r.status(self.p|{'policy':{'groups':['none'],'max_sensitivity':'public','assigned_only':True}}))
        self.assert_code('not_found',lambda:self.r.status({'tenant':'missing','role':'admin','subject':'cli'}))
        self.assertEqual(self.r.plan(self.p,'event')['row_count'],1)

    def test_retention_prune_archive_receipt_duplicate_and_sequence(self):
        self.policy()
        old=self.e(1,attributes={'event_type':'routine','text':'Привет'})
        seq=self.accept([old])[0]
        before=self.s.telemetry.health(self.p)['stored_event_bytes']
        path,a=self.archived()
        doc=load_archive(path,a['sha256'])
        self.assertEqual(doc['records'][0]['payload']['seq'],seq)
        self.assertEqual(a['checkpoint']['digest'],self.s.export(self.p)['checkpoint'])
        with self.assertRaises(FileExistsError):self.r.archive(self.p,'event',path)
        self.assertEqual(self.r.prune(self.p,path,a['sha256'],'verified copy')['deleted'],1)
        self.assertEqual(self.r.status(self.p)['usage'],{'events':0,'event_bytes':0})
        self.assertGreater(before,0)
        self.assertEqual(self.r.prune(self.p,path,a['sha256'],'retry')['duplicate'],True)
        audit=self.s.export(self.p)
        self.assertEqual(self.s.ingest(self.p,{'events':[old]})['duplicates'],[seq])
        self.assert_code('idempotency_conflict',lambda:self.s.ingest(self.p,{'events':[old|{'attributes':{}}]}))
        self.assertEqual(self.s.export(self.p),audit)
        self.assertEqual(self.s.search(self.p,{})['items'],[])
        self.assertEqual(self.s.process(),0)
        self.assertGreater(self.s.ingest(self.p,{'events':[self.e(2)]})['accepted'][0],seq)
        self.assertTrue(verify(self.s.export(self.p))['valid'])
        restart=Store(self.path)
        self.assertEqual(restart.ingest(self.p,{'events':[old]})['duplicates'],[seq])

    def test_retention_protects_pending_dead_linked_and_young_events(self):
        self.policy()
        lead=self.s.authenticate(self.s.identity('a','lead','lead'))
        rule=self.s.rule(self.p,{'name':'linked','field':'event_type','operator':'eq','value':'match'})
        self.s.publish(lead,rule['id'],rule['version'])
        done=self.accept([self.e(1)])[0]
        pending=self.accept([self.e(2)],process=False)[0]
        # Fixture states deliberately exclude dead and unfinished delivery.
        with self.s.tx() as db:
            db.execute("UPDATE events SET work_state='dead' WHERE seq=?",(pending,))
        retry=self.accept([self.e(3)],process=False,deliver=False)[0]
        with self.s.tx() as db:
            db.execute("UPDATE events SET work_state='retry',next_attempt=? WHERE seq=?",(time.time()+600,retry))
        undelivered=self.accept([self.e(4)],deliver=False)[0]
        linked=self.accept([self.e(5,attributes={'event_type':'match'})])[0]
        young=self.accept([self.e(6)],old=False)[0]
        # Return a delivered event to pending delivery fixture (not eligible).
        with self.s.tx() as db:
            db.execute("UPDATE delivery_queue SET state='retry',receipt=NULL WHERE tenant='a' AND stream='event' AND seq=?",(undelivered,))
        alert=self.s.list(self.p,'alerts')[0]
        case=self.s.create_case(self.p,{'title':'linked','owner':'operator','alert_id':alert['id']},'retention-case')
        evidence=self.s.evidence(self.p,{'case_id':case['id'],'name':'evidence','content':'do not remove'})
        self.assertEqual(self.r.plan(self.p,'event')['sequences'],[done])
        path,a=self.archived()
        self.r.prune(self.p,path,a['sha256'],'test')
        self.assertEqual({e['sequence'] for e in self.s.search(self.p,{})['items']},{pending,retry,undelivered,linked,young})
        self.assertEqual(self.s.export(self.p)['evidence'],[evidence])
        self.assertTrue(verify(self.s.export(self.p))['valid'])

    def test_retention_hold_revalidated_at_prune_and_release_cas(self):
        self.policy()
        seqs=self.accept([self.e(1),self.e(2)])
        path,a=self.archived()
        self.hold('event',seqs[1])
        self.assertEqual(self.r.plan(self.p,'event')['sequences'],[seqs[0]])
        self.assert_code('retention_protected',lambda:self.r.prune(self.p,path,a['sha256'],'blocked'))
        self.assertEqual(self.r.status(self.p)['usage']['events'],2)
        self.hold('asset',self.asset['id'])
        self.assertEqual(self.r.plan(self.p,'event')['row_count'],0)
        self.assert_code('version_conflict',lambda:self.hold('event',seqs[1],0,False))
        self.hold('event',seqs[1],1,False)
        self.hold('asset',self.asset['id'],1,False)
        self.hold('tenant','*')
        self.assertEqual(self.r.plan(self.p,'event')['row_count'],0)
        self.hold('tenant','*',1,False)
        self.assertEqual(self.r.prune(self.p,path,a['sha256'],'after release')['deleted'],2)

    def test_retention_stale_policy_record_and_tampered_archive(self):
        self.policy()
        seq=self.accept([self.e(1)])[0]
        path,a=self.archived()
        original=path.read_bytes()
        path.write_bytes(original+b' ')
        self.assert_code('archive_integrity',lambda:self.r.prune(self.p,path,a['sha256'],'wrong'))
        path.write_bytes(original)
        self.policy(version=1,events=2)
        self.assert_code('stale_archive',lambda:self.r.prune(self.p,path,a['sha256'],'old policy'))
        self.policy(version=2)
        path,b=self.archived(name='new.json')
        with self.s.tx() as db:db.execute('UPDATE events SET work_revision=work_revision+1 WHERE seq=?',(seq,))
        self.assert_code('stale_archive',lambda:self.r.prune(self.p,path,b['sha256'],'changed'))
        self.assertEqual(self.r.status(self.p)['usage']['events'],1)

    def test_retention_fails_on_bad_receipt_or_envelope(self):
        self.policy();seq=self.accept([self.e(1)])[0]
        with self.s.tx() as db:
            receipt=db.execute("SELECT receipt FROM delivery_queue WHERE stream='event' AND seq=?",(seq,)).fetchone()[0]
            db.execute("UPDATE delivery_queue SET receipt=? WHERE stream='event' AND seq=?",('f'*64,seq))
        self.assert_code('archive_integrity',lambda:self.archived())
        with self.s.tx() as db:
            db.execute("UPDATE delivery_queue SET receipt=? WHERE stream='event' AND seq=?",(receipt,seq))
            db.execute("UPDATE events SET envelope_digest=? WHERE seq=?",('f'*64,seq))
        self.assert_code('archive_integrity',lambda:self.archived())
        self.assertEqual(self.r.status(self.p)['usage']['events'],1)

    def test_retention_checkpoint_detects_tampered_prefix_and_tail(self):
        self.policy();self.accept([self.e(1)])
        path,a=self.archived()
        self.s.create_asset(self.p,{'hostname':'tail','os':'Linux'})
        with self.s.tx() as db:
            row=db.execute("SELECT seq,hash FROM audit WHERE tenant='a' ORDER BY seq DESC LIMIT 1").fetchone()
            db.execute("UPDATE audit SET hash=? WHERE seq=?",('f'*64,row['seq']))
        self.assert_code('audit_integrity',lambda:self.r.prune(self.p,path,a['sha256'],'corrupt tail'))
        with self.s.tx() as db:
            db.execute("UPDATE audit SET hash=? WHERE seq=?",(row['hash'],row['seq']))
            first=db.execute("SELECT seq,hash FROM audit WHERE tenant='a' ORDER BY seq LIMIT 1").fetchone()
            db.execute("UPDATE audit SET hash=? WHERE seq=?",('f'*64,first['seq']))
        self.assert_code('audit_integrity',lambda:self.r.prune(self.p,path,a['sha256'],'corrupt prefix'))
        self.assertEqual(self.r.status(self.p)['usage']['events'],1)

    def test_retention_audit_ledger_cleanup_preserves_chain_and_holds(self):
        self.policy()
        old=datetime.fromtimestamp(time.time()-172800,timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
        with patch('bastion.core.utc',return_value=old):
            self.s.create_asset(self.p,{'hostname':'old','os':'Linux'})
        self.dispatcher.run()
        self.hold('asset',self.asset['id'])
        self.assertEqual(self.r.plan(self.p,'audit')['row_count'],0)
        self.hold('asset',self.asset['id'],1,False)
        path,a=self.archived('audit')
        before=self.s.export(self.p)
        self.r.prune(self.p,path,a['sha256'],'archive old delivery')
        after=self.s.export(self.p)
        self.assertEqual(before['audit'],after['audit'][:-1])
        self.assertEqual(before['evidence'],after['evidence'])
        self.assertEqual(self.r.status(self.p)['archived_audit_deliveries'],1)
        self.assertTrue(verify(after)['valid'])
        self.assertEqual(self.dispatcher.run()['failed'],0)

    def test_retention_transaction_rolls_back_after_delete_and_archive_reusable(self):
        self.policy();self.accept([self.e(1),self.e(2)])
        path,a=self.archived()
        before=self.s.export(self.p)
        with patch.object(self.s,'audit',side_effect=sqlite3.OperationalError('injected')):
            with self.assertRaises(sqlite3.OperationalError):self.r.prune(self.p,path,a['sha256'],'rollback')
        self.assertEqual(self.r.status(self.p)['usage']['events'],2)
        self.assertEqual(self.r.status(self.p)['archived_events'],0)
        self.assertEqual(self.s.export(self.p),before)
        self.assertEqual(self.r.prune(self.p,path,a['sha256'],'retry')['deleted'],2)

    def test_retention_concurrent_prune_ingest_and_tenant_isolation(self):
        self.policy();event=self.e(1);seq=self.accept([event])[0]
        path,a=self.archived()
        other=self.s.authenticate(self.s.identity('b','operator','admin'))
        asset=self.s.create_asset(other,{'hostname':'other','os':'Linux'})
        self.s.ingest(other,{'events':[event|{'asset_id':asset['id']}]})
        self.assert_code('forbidden',lambda:self.r.prune(other,path,a['sha256'],'cross tenant'))
        self.assert_code('not_found',lambda:self.r.hold(other,'event',str(seq),active=True,version=0,reason='cross tenant'))
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures=[pool.submit(self.r.prune,self.p,path,a['sha256'],'concurrent') for _ in range(2)]
            futures += [pool.submit(self.s.ingest,self.p,{'events':[event]}) for _ in range(2)]
            results=[f.result() for f in futures]
        self.assertEqual(sorted(r['deleted'] for r in results[:2]),[0,1])
        self.assertEqual([r['duplicates'] for r in results[2:]],[[seq],[seq]])
        self.assertEqual(self.r.status(other)['usage']['events'],1)

    def test_retention_byte_limit_multibyte_concurrent_load(self):
        # 12 parallel all-or-nothing batches, ~4.4 MiB offered to a 1 MiB tenant.
        batches=[[self.e(i*25+j,attributes={'text':'я'*7000}) for j in range(25)] for i in range(12)]
        def offer(batch):
            try:return len(self.s.ingest(self.p,{'events':batch})['accepted'])
            except Problem as ex:
                self.assertEqual(ex.code,'storage_capacity');return 0
        with ThreadPoolExecutor(max_workers=4) as pool:
            accepted=list(pool.map(offer,batches))
        self.assertEqual(sum(accepted),50)
        health=self.s.telemetry.health(self.p)
        with self.s.connect() as db:
            actual=db.execute("SELECT COUNT(*),SUM(length(CAST(body AS BLOB))) FROM events WHERE tenant='a'").fetchone()
        self.assertEqual((health['stored_events'],health['stored_event_bytes']),tuple(actual))
        self.assertLessEqual(health['stored_event_bytes'],MIB)
        self.assertEqual(sum(bool(n) for n in accepted),2)
        first=next(b for b,n in zip(batches,accepted) if n)
        self.assertEqual(len(self.s.ingest(self.p,{'events':first})['duplicates']),25)
        self.assertEqual(Store(self.path).retention.status(self.p)['usage']['event_bytes'],actual[1])

    def test_retention_migration_v6_and_backup_preserve_counters(self):
        from retention_fixture import remove_v7
        self.accept([self.e(1)])
        before=self.s.retention.status(self.p)['usage']
        with self.s.tx() as db:remove_v7(db)
        self.s=Store(self.path);self.r=self.s.retention
        self.assertIn('.pre-v7-',self.s.migration_backup)
        self.assertEqual(self.r.status(self.p)['usage'],before)
        self.policy();path,a=self.archived()
        self.r.prune(self.p,path,a['sha256'],'test')
        dest=self.root/'backup.sqlite3';backup_file(self.path,dest)
        restored=Store(dest)
        self.assertEqual(restored.retention.status(self.p)['archived_events'],1)
        self.assertEqual(restored.ingest(self.p,{'events':[self.e(1)]})['duplicates'],[1])
        self.assertTrue(verify(restored.export(self.p))['valid'])

    def test_retention_cli_archive_verify_and_explicit_prune(self):
        self.policy();self.accept([self.e(1)])
        base=[sys.executable,'-m','bastion','--db',str(self.path),'retention']
        def cli(operation,*args):
            return subprocess.run(base+[operation,'--tenant','a',*args],capture_output=True,encoding='utf-8')
        dest=str(self.root/'cli.json')
        planned=cli('plan','--stream','event')
        self.assertEqual(planned.returncode,0,planned.stderr)
        self.assertEqual(json.loads(planned.stdout)['row_count'],1)
        made=cli('archive','--stream','event','--file',dest)
        self.assertEqual(made.returncode,0,made.stderr)
        sha=json.loads(made.stdout)['sha256']
        self.assertEqual(cli('verify','--file',dest,'--sha256',sha).returncode,0)
        self.assertNotEqual(cli('prune','--file',dest,'--sha256',sha).returncode,0)
        pruned=cli('prune','--file',dest,'--sha256',sha,'--reason','checked copy')
        self.assertEqual(pruned.returncode,0,pruned.stderr)
        self.assertEqual(json.loads(pruned.stdout)['deleted'],1)
        self.assertEqual(self.r.status(self.p)['archived_events'],1)
