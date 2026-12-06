"""Local finding intake, SBOM reconciliation and audited lab remediation."""
from datetime import date, datetime, timezone
import heapq
import uuid
import time

from .analytics import timestamp
from .policy import policy_of
from .core import canonical, digest, exact_fields, require, text_field, utc

SEVERITY = {'info': 0, 'low': 3, 'medium': 8, 'high': 15, 'critical': 20}
TRANSITIONS = {
    'open': {'investigating', 'remediation_planned', 'accepted', 'false_positive'},
    'investigating': {'open', 'remediation_planned', 'accepted', 'false_positive'},
    'remediation_planned': {'investigating', 'mitigated', 'fixed', 'accepted'},
    'mitigated': {'investigating', 'remediation_planned', 'fixed', 'accepted'},
    'accepted': {'investigating'}, 'fixed': {'investigating'}, 'false_positive': {'investigating'},
}


class Posture:
    def __init__(self, store):
        self.store = store
        from .sbom import SBOM
        self.sbom = SBOM(store)

    def ingest(self, p, body):
        self.store.authorize(p, 'publish')  # Full admin/lead; scanner source is a declared label, not an identity.
        exact_fields(body, ['source', 'observed_at', 'findings'], ['source', 'observed_at', 'findings'])
        source = text_field(body, 'source')
        observed = timestamp(body['observed_at'])
        items = body['findings']
        require(isinstance(items, list) and 1 <= len(items) <= 100)
        require(len(canonical(body).encode()) <= 262144, 'payload_size', 'Импорт ограничен 256 КиБ', 413)
        normalized, seen = [], set()
        for item in items:
            exact_fields(item, ['external_id', 'asset_id', 'title', 'component', 'component_version', 'vulnerability_id', 'severity'],
                         ['external_id', 'asset_id', 'title', 'component', 'component_version', 'vulnerability_id', 'severity'])
            record = {key: text_field(item, key) for key in item}
            require(record['severity'] in SEVERITY)
            key = (record['asset_id'], record['external_id'])
            require(key not in seen, 'duplicate_finding', 'Повтор записи внутри импорта', 409)
            seen.add(key)
            normalized.append(record)
        created, duplicates = [], []
        with self.store.tx() as db:
            self.store.live_principal(db, p)
            for record in normalized:
                asset = self.store.get(db, p, 'assets', record['asset_id'])
                identity = digest([p['tenant'], source, record['asset_id'], record['external_id']])
                object_id = str(uuid.uuid5(uuid.NAMESPACE_URL, 'bastion-finding:'+identity))
                observation = {'source': source, 'observed_at': observed, **record}
                fingerprint = digest(observation)
                old = self.store.raw_object(db, p['tenant'], 'findings', object_id)
                if old:
                    require(old['observation_sha256'] == fingerprint, 'idempotency_conflict',
                            'Идентификатор уже связан с другим наблюдением; используйте новый external_id', 409)
                    duplicates.append(object_id)
                    continue
                finding = self.store.base(p, **observation, observation_sha256=fingerprint,
                    import_sha256=digest(body), status='open', owner='', due_date=None, history=[],
                    verification='manual-import-unverified', evidence_id=None)
                finding['id'] = object_id
                finding['history'].append({'time': utc(), 'actor': p['subject'], 'action': 'imported'})
                self.store.put(db, p, 'findings', finding, 'finding.imported')
                created.append(object_id)
        return {'created': created, 'duplicates': duplicates, 'atomic': True}

    def list(self, p, after='', limit=500):
        self.store.authorize(p, 'read')
        require(isinstance(after, str) and len(after) <= 200 and type(limit) is int and 1 <= limit <= 500)
        def key(obj):
            return (-obj['priority_score'], obj['id'])
        position = None
        if after:
            parts = after.split(':', 1)
            require(len(parts) == 2 and parts[0].isdecimal() and int(parts[0]) <= 100 and bool(parts[1]))
            position = (-int(parts[0]), parts[1])
        with self.store.read(p) as db:
            def visible():
                today = datetime.now(timezone.utc).date().isoformat()
                for _, obj, lookup in self.store.scoped_objects(db, p, 'findings'):
                    asset = lookup('assets', obj['asset_id'])
                    score = SEVERITY[obj['severity']] * asset['criticality']
                    result = obj | {'priority_score': score, 'asset_criticality': asset['criticality'],
                        'overdue': bool(obj['due_date'] and obj['due_date'] < today
                                        and obj['status'] not in ('fixed', 'false_positive', 'accepted'))}
                    if position is None or key(result) > position:
                        yield result
            result = heapq.nsmallest(limit+1, visible(), key=key)
        return {'items': result[:limit], 'limit': limit,
                'next_cursor': str(result[limit-1]['priority_score'])+':'+result[limit-1]['id'] if len(result)>limit else None,
                'priority_model': 'severity-weight-times-asset-criticality'}

    def update(self, p, object_id, body, version):
        self.store.authorize(p, 'case')
        exact_fields(body, ['status', 'owner', 'due_date', 'reason', 'evidence_id', 'verification_scan_id'], ['status', 'owner', 'due_date', 'reason'])
        status, owner, reason = text_field(body, 'status'), text_field(body, 'owner'), text_field(body, 'reason', 2000)
        require(status in TRANSITIONS)
        require(not policy_of(p)['assigned_only'] or owner == p['subject'], 'forbidden', 'Доступ только к своим назначениям', 403)
        due = body['due_date']
        if due is not None:
            require(isinstance(due, str))
            try:
                require(date.fromisoformat(due).isoformat() == due)
            except ValueError:
                require(False, 'invalid_date', 'Срок должен иметь вид YYYY-MM-DD')
        if status == 'remediation_planned':
            require(due is not None, 'invalid_date', 'Для плана исправления нужен срок')
        if status in ('fixed', 'accepted', 'false_positive'):
            self.store.authorize(p, 'publish')
        with self.store.tx() as db:
            self.store.live_principal(db, p)
            finding = self.store.get(db, p, 'findings', object_id)
            require(finding['version'] == version, 'version_conflict', 'Находка уже изменена', 409)
            require(status == finding['status'] or status in TRANSITIONS[finding['status']],
                    'invalid_transition', 'Недопустимый переход', 409)
            assigned = db.execute("SELECT * FROM identities WHERE tenant=? AND subject=? AND role IN ('admin','lead','analyst') "
                                  'AND revoked=0 AND expires>?', (p['tenant'], owner, time.time())).fetchone()
            require(assigned is not None, 'invalid_owner', 'Нужен действующий ответственный', 422)
            self.store.get(db, dict(assigned), 'assets', finding['asset_id'])
            evidence_id = body.get('evidence_id')
            if evidence_id is not None:
                require(isinstance(evidence_id, str) and bool(evidence_id))
                evidence = self.store.get(db, p, 'evidence', evidence_id)
                case = self.store.get(db, p, 'cases', evidence['case_id'])
                alert = self.store.get(db, p, 'alerts', case['alert_id'])
                require(alert['asset_id'] == finding['asset_id'], 'scope_mismatch', 'Доказательство относится к другому активу', 422)
            confirmation=None
            if status == 'fixed':
                require(evidence_id is not None, 'missing_evidence', 'Нужно доказательство проверки исправления', 422)
                if finding.get('origin')=='sbom':
                    confirmation=self.sbom.confirm(db,p,finding,evidence,body.get('verification_scan_id'),owner)
            require('verification_scan_id' not in body or confirmation is not None,
                    'invalid_request','ID скана применяется только для подтверждения SBOM-находки')
            history={'time': utc(), 'actor': p['subject'], 'from': finding['status'], 'to': status,
                     'reason': reason, 'owner': owner, 'due_date': due, 'evidence_id': evidence_id}
            if finding.get('origin')=='sbom':
                finding.update(fix_confirmation=confirmation,
                    verification='independent-lab-review-unverified-source' if confirmation else 'sbom-fixture-match-unverified')
                if confirmation:
                    history['fix_confirmation']=confirmation
            finding['history'].append(history)
            finding.update(status=status, owner=owner, due_date=due, evidence_id=evidence_id, version=version+1)
            return self.store.put(db, p, 'findings', finding, 'finding.updated')
