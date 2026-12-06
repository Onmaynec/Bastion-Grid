"""Reproducible synthetic SQLite benchmark. No production data or SLO claims."""
import argparse
import json
import platform
import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from bastion.core import Store
from bastion import __version__


class TraceStore(Store):
    statements = None

    def _connect(self):
        db = super()._connect()
        if self.statements is not None:
            db.set_trace_callback(self.statements.append)
        return db

    def measure(self, operation):
        self.statements = []
        start = time.perf_counter()
        try:
            value = operation()
            elapsed = time.perf_counter() - start
        finally:
            statements, self.statements = self.statements, None
        selects = [s for s in statements if s.lstrip().upper().startswith('SELECT ')]
        return value, {
            'seconds': round(elapsed, 6),
            'selects': len(selects),
            'write_transactions': sum(s == 'BEGIN IMMEDIATE' for s in statements),
            'rule_reads': sum("kind='rules'" in s for s in selects),
            'reference_reads': sum('FROM objects WHERE tenant=' in s and (' AND id=' in s or ' AND id IN (' in s)
                                   for s in selects),
        }


def fixture(path, count):
    store = TraceStore(path)
    admin = store.authenticate(store.identity('bench','operator','admin'))
    lead = store.authenticate(store.identity('bench','reviewer','lead'))
    principal = store.authenticate(store.access.issue(admin, {
        'subject':'reader', 'role':'analyst', 'ttl_seconds':3600,
        'policy':{'groups':['visible'],'max_sensitivity':'internal','assigned_only':False}
    })['token'])
    assets = [store.create_asset(admin, {'hostname':f'host-{i}','os':'Linux',
               'group':'visible' if i%2 else 'hidden'}) for i in range(16)]
    for i in range(8):
        rule = store.rule(admin, {'name':f'rule-{i}','field':'event_type',
                                 'operator':'eq','value':'heartbeat' if i == 0 else f'absent-{i}'})
        if i < 6:
            store.publish(lead, rule['id'], rule['version'])
    events = [{'event_id':str(i),'source_id':'bench','asset_id':assets[i%len(assets)]['id'],
               'event_time':'2026-11-28T00:00:00Z','schema_version':1,
               'attributes':{'event_type':'heartbeat'}} for i in range(count)]
    for start in range(0,count,100):
        store.ingest(admin, {'events':events[start:start+100]})
    completed, process = store.measure(lambda: store.process(limit=count))
    assert completed == count
    found, search = store.measure(lambda: store.search(principal, {'limit':100}))
    assert len(found['items']) == min(count//2,100)
    overview, overview_metrics = store.measure(lambda: store.overview(principal))
    assert overview['counts']['alerts'] == count//2
    alerts, alerts_metrics = store.measure(lambda: store.collection(principal, 'alerts', limit=500))
    assert len(alerts['items']) == min(count//2,500)
    return {'process':process,'search':search,'overview':overview_metrics,'alerts':alerts_metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--events', type=int, default=400, choices=range(2,1001,2), metavar='2–1000 (even)')
    parser.add_argument('--repeats', type=int, default=3, choices=range(1,11))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        trials = [fixture(Path(temp)/f'run-{i}.sqlite', args.events) for i in range(args.repeats)]
    summary = {operation:{key:statistics.median(t[operation][key] for t in trials)
                         for key in metrics} for operation,metrics in trials[0].items()}
    report = {'version':__version__, 'python':platform.python_version(), 'sqlite':sqlite3.sqlite_version,
              'platform':platform.platform(), 'events':args.events, 'repeats':args.repeats,
              'rules':8,'published_rules':6,'assets':16,'summary_median':summary,'trials':trials}
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
