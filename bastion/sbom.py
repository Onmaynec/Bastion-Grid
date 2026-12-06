"""Offline inventory reconciliation. Scanner and fixture claims are not trusted evidence."""
import base64
import binascii
import hashlib
import json
import re
import time
import uuid
from datetime import datetime

from .analytics import timestamp
from .core import canonical, digest, exact_fields, page_result, require, text_field, utc

MAX_DOCUMENT = 262144
MAX_COMPONENTS = 250
MAX_ADVISORIES = 100
MAX_TRACKED = 500
MAX_FEED_AGE = 30 * 86400
MAX_CONFIRM_AGE = 7 * 86400
LEVELS = ('info', 'low', 'medium', 'high', 'critical')
# Deliberately restricted literal coordinates: no qualifiers, encoding, subpaths
# or version ranges. Never guess package identity or version equivalence.
PACKAGE = re.compile(r'pkg:(?:pypi|npm|maven|generic)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*', re.ASCII)
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~-]{0,199}', re.ASCII)
KINDS = {'cmdb': ('posture_cmdb', 'posture.cmdb.registered'),
         'feeds': ('posture_feed', 'posture.feed.registered'),
         'scans': ('posture_scan', 'posture.scan.imported')}


def bounded(body, maximum=MAX_DOCUMENT):
    try:
        size = len(canonical(body).encode())
    except (ValueError, TypeError, UnicodeError, RecursionError):
        require(False, 'invalid_document', 'Некорректный JSON')
    require(size <= maximum, 'payload_size', 'Размер документа превышает лимит', 413)


def identifier(tenant, kind, *parts):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, 'bastion-posture:'+digest([tenant, kind, *parts])))


def literal(body, key, maximum=200):
    value = text_field(body, key, maximum)
    require(body[key] == value, 'invalid_document', 'Пробелы по краям идентификатора запрещены')
    return value


def seconds(value):
    return datetime.fromisoformat(value).timestamp()


def observed_time(value):
    normalized = timestamp(value)
    require(seconds(normalized) <= time.time()+300, 'invalid_time', 'Наблюдение не может быть из будущего')
    return normalized


def package_key(value):
    require(isinstance(value, str) and len(value)<=200 and PACKAGE.fullmatch(value),
            'unsupported_purl', 'Требуется простой PURL без версии, qualifiers, subpath и percent encoding', 422)
    require(all(s not in ('.','..') for s in value.split('/')), 'unsupported_purl', status=422)
    # Reject aliases in the ecosystems for which case normalization is required.
    if value.startswith('pkg:pypi/'):
        name = value.split('/',1)[1]
        require(re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*',name) is not None, 'unsupported_purl', status=422)
    if value.startswith('pkg:npm/'):
        require(value == value.lower() and value.count('/')==1, 'unsupported_purl', status=422)
    if value.startswith('pkg:maven/'):
        require(value.count('/')==2, 'unsupported_purl', status=422)
    return value


def version_key(value):
    require(isinstance(value, str) and VERSION.fullmatch(value), 'unsupported_version',
            'Требуется точная версия без диапазона', 422)
    return value


def component(purl, declared_version, name):
    require(isinstance(purl, str) and len(purl)<=401 and purl.count('@')==1,
            'unsupported_purl', 'Компонент должен содержать PURL с точной версией', 422)
    package, version = purl.rsplit('@',1)
    package_key(package)
    version_key(version)
    require(version == declared_version, 'version_mismatch', 'Версия PURL не совпадает с версией компонента', 422)
    require(isinstance(name,str) and 0<len(name.strip())<=200, 'invalid_sbom', 'Нет имени компонента')
    return {'package':package,'version':version,'name':name.strip()}


def parse_inventory(document):
    """Import a conservative JSON subset of CycloneDX 1.5–1.7 and SPDX 2.3."""
    bounded(document)
    require(isinstance(document,dict), 'invalid_sbom')
    components, refs = [], set()

    def add(record, reference):
        require(len(components)<MAX_COMPONENTS, 'component_limit', 'Лимит 250 компонентов', 413)
        if reference is not None:
            require(isinstance(reference,str) and 0<len(reference)<=400 and reference not in refs,
                    'duplicate_component_ref', 'Неоднозначная ссылка на компонент', 422)
            refs.add(reference)
        components.append(record)

    if document.get('bomFormat')=='CycloneDX':
        require(document.get('specVersion') in ('1.5','1.6','1.7') and 'spdxVersion' not in document,
                'unsupported_sbom', 'Поддерживается CycloneDX JSON 1.5–1.7', 422)
        layout = 'cyclonedx-'+document['specVersion']
        def walk(items, depth=0):
            require(isinstance(items,list) and depth<=8 and len(items)<=MAX_COMPONENTS, 'invalid_sbom')
            for item in items:
                require(isinstance(item,dict), 'invalid_sbom')
                add(component(item.get('purl'),item.get('version'),item.get('name')),item.get('bom-ref'))
                if 'components' in item:
                    walk(item['components'],depth+1)
        require('components' in document, 'invalid_sbom', 'Нужен массив components')
        walk(document['components'])
        metadata = document.get('metadata',{})
        require(isinstance(metadata,dict), 'invalid_sbom')
        root = metadata.get('component')
        if root is not None:
            require(isinstance(root,dict), 'invalid_sbom')
            # The root can be descriptive application metadata. Include it if
            # it identifies a package, never omit its nested inventory.
            if 'purl' in root:
                walk([root])
            elif 'components' in root:
                walk(root['components'],1)
    elif document.get('spdxVersion')=='SPDX-2.3' and 'bomFormat' not in document:
        layout = 'spdx-2.3'
        require(isinstance(document.get('packages'),list) and len(document['packages'])<=MAX_COMPONENTS,
                'invalid_sbom', 'Нужен массив packages')
        for item in document['packages']:
            require(isinstance(item,dict), 'invalid_sbom')
            reference = literal(item,'SPDXID',400)
            require(reference.startswith('SPDXRef-'), 'invalid_sbom')
            external = item.get('externalRefs',[])
            require(isinstance(external,list) and all(isinstance(r,dict) for r in external), 'invalid_sbom')
            urls = [r.get('referenceLocator') for r in external
                    if r.get('referenceType')=='purl' and r.get('referenceCategory')=='PACKAGE-MANAGER']
            require(len(urls)==1, 'unsupported_purl', 'Нужна ровно одна PACKAGE-MANAGER/purl ссылка', 422)
            add(component(urls[0],item.get('versionInfo'),item.get('name')),reference)
    else:
        require(False, 'unsupported_sbom', 'Поддерживаются CycloneDX 1.5–1.7 и SPDX 2.3 JSON', 422)
    # Inventory may include several versions of a package. A single affected
    # version wins over a fixed one; duplicate coordinates are harmless.
    unique = {}
    for item in components:
        unique.setdefault((item['package'],item['version']),item)
    return layout, [unique[key] for key in sorted(unique)]


def normalize_feed(body):
    exact_fields(body, ['revision','issued_at','entries'], ['revision','issued_at','entries'])
    bounded(body)
    revision=literal(body,'revision')
    issued=observed_time(body['issued_at'])
    entries=body['entries']
    require(isinstance(entries,list) and 1<=len(entries)<=MAX_ADVISORIES, 'invalid_feed')
    result = {}
    for entry in entries:
        fields=['vulnerability_id','package','title','severity','affected_versions','fixed_versions']
        exact_fields(entry,fields,fields)
        vuln=literal(entry,'vulnerability_id')
        package=package_key(entry['package'])
        title=text_field(entry,'title')
        require(entry['severity'] in LEVELS, 'invalid_feed')
        versions = {}
        for key in ('affected_versions','fixed_versions'):
            values=entry[key]
            require(isinstance(values,list) and len(values)<=100 and (key!='affected_versions' or values), 'invalid_feed')
            normalized=[version_key(v) for v in values]
            require(len(normalized)==len(set(normalized)), 'invalid_feed')
            versions[key]=sorted(normalized)
        require(not set(versions['affected_versions']) & set(versions['fixed_versions']),
                'invalid_feed', 'Affected и fixed версии не могут пересекаться')
        require((package,vuln) not in result, 'duplicate_advisory', 'Повтор package/vulnerability', 409)
        result[(package,vuln)]={'package':package,'vulnerability_id':vuln,'title':title,
                               'severity':entry['severity'],**versions}
    return {'revision':revision,'issued_at':issued,'entries':[result[key] for key in sorted(result)]}


def inventory_versions(components):
    result={}
    for item in components:
        result.setdefault(item['package'],set()).add(item['version'])
    return result


def assess(versions, entry, matching_feed, fresh):
    if entry and versions & set(entry['affected_versions']):
        return 'observed'
    if not versions:
        return 'not_observed'
    if (entry and matching_feed and fresh and versions <= set(entry['fixed_versions'])):
        return 'fixed_candidate'
    return 'unknown'


class SBOM:
    def __init__(self, store):
        self.store=store

    def _immutable(self, db, p, route, object_id):
        kind, action=KINDS[route]
        obj=self.store.raw_object(db,p['tenant'],kind,object_id)
        require(obj is not None,'not_found','Запись не найдена',404)
        # Bind immutable records to their audited canonical body. This is a
        # local integrity check, not an external signature/trust anchor.
        self._audited_body(db,p,obj,action)
        require(obj['id']==object_id,'provenance_error',status=409)
        return obj

    @staticmethod
    def _audited_body(db,p,obj,action):
        rows=db.execute("SELECT body FROM audit WHERE tenant=? AND json_extract(body,'$.action')=? "
                        "AND json_extract(body,'$.resource')=? ORDER BY seq LIMIT 2",
                        (p['tenant'],action,obj['id'])).fetchall()
        valid=False
        try:
            valid=(len(rows)==1 and json.loads(rows[0]['body'])['details']['body_sha256']==digest(obj)
                   and obj['tenant_id']==p['tenant'] and obj['version']==1)
        except (KeyError,ValueError,TypeError):
            pass
        require(valid,'provenance_error','Целостность записи не подтверждена',409)

    def register_mapping(self,p,body):
        self.store.authorize(p,'publish')
        exact_fields(body,['namespace','external_id','asset_id'],['namespace','external_id','asset_id'])
        record={k:literal(body,k) for k in ('namespace','external_id','asset_id')}
        object_id=identifier(p['tenant'],'cmdb',record['namespace'],record['external_id'])
        with self.store.tx() as db:
            self.store.live_principal(db,p)
            self.store.get(db,p,'assets',record['asset_id'])
            old=self.store.raw_object(db,p['tenant'],'posture_cmdb',object_id)
            if old:
                old=self._immutable(db,p,'cmdb',object_id)
                require(old['mapping']==record,'mapping_conflict','CMDB привязка неизменяема',409)
                return old
            obj=self.store.base(p,mapping=record,mapping_sha256=digest(record))
            obj['id']=object_id
            return self.store.put(db,p,'posture_cmdb',obj,KINDS['cmdb'][1])

    def register_feed(self,p,body):
        self.store.authorize(p,'publish')
        normalized=normalize_feed(body)
        object_id=identifier(p['tenant'],'feed',normalized['revision'])
        with self.store.tx() as db:
            self.store.live_principal(db,p)
            old=self.store.raw_object(db,p['tenant'],'posture_feed',object_id)
            if old:
                old=self._immutable(db,p,'feeds',object_id)
                require(old['feed_sha256']==digest(body),'idempotency_conflict','Ревизия fixture уже существует',409)
                return old
            obj=self.store.base(p,revision=normalized['revision'],issued_at=normalized['issued_at'],
                                fixture=body,feed_sha256=digest(body),trust='offline-fixture-unverified')
            obj['id']=object_id
            return self.store.put(db,p,'posture_feed',obj,KINDS['feeds'][1])

    def list_records(self,p,route,after='',limit=50):
        self.store.authorize(p,'publish')
        require(route in KINDS and isinstance(after,str) and len(after)<=200 and type(limit) is int and 1<=limit<=50)
        with self.store.read(p) as db:
            rows=db.execute('SELECT body FROM objects WHERE tenant=? AND kind=? AND id>? ORDER BY id LIMIT ?',
                            (p['tenant'],KINDS[route][0],after,limit+1)).fetchall()
            items=[{k:v for k,v in json.loads(r['body']).items() if k not in ('document','fixture','results','components')}
                   for r in rows]
        return page_result(items,limit)

    def record(self,p,route,object_id):
        self.store.authorize(p,'publish')
        with self.store.read(p) as db:
            return self._immutable(db,p,route,object_id)

    def import_scan(self,p,body):
        self.store.authorize(p,'publish')
        fields=['mapping_id','feed_id','source','scan_id','observed_at','document']
        exact_fields(body,fields,fields)
        bounded(body)
        mapping_id,feed_id,source,external_id=(literal(body,k) for k in fields[:4])
        observed=observed_time(body['observed_at'])
        layout,components=parse_inventory(body['document'])
        versions=inventory_versions(components)
        payload_sha=digest(body)
        with self.store.tx() as db:
            self.store.live_principal(db,p)
            mapping=self._immutable(db,p,'cmdb',mapping_id)
            asset=self.store.get(db,p,'assets',mapping['mapping']['asset_id'])
            feed=self._immutable(db,p,'feeds',feed_id)
            normalized=normalize_feed(feed['fixture'])
            require(seconds(normalized['issued_at'])<=seconds(observed),'invalid_time','Fixture новее скана')
            fresh=seconds(observed)-seconds(normalized['issued_at'])<=MAX_FEED_AGE
            entries={(e['package'],e['vulnerability_id']):e for e in normalized['entries']}
            object_id=identifier(p['tenant'],'scan',asset['id'],source,external_id)
            head_id=identifier(p['tenant'],'head',asset['id'],source)
            old=self.store.raw_object(db,p['tenant'],'posture_scan',object_id)
            if old:
                old=self._immutable(db,p,'scans',object_id)
                require(old['payload_sha256']==payload_sha,'idempotency_conflict','Scan ID уже связан с другим документом',409)
                return {'id':object_id,'duplicate':True,**old['results']}
            head=self.store.raw_object(db,p['tenant'],'posture_head',head_id)
            require(head is None or observed>head['observed_at'],'stale_scan','Скан не новее последнего принятого наблюдения',409)
            tracked={}
            for row in db.execute("SELECT body FROM objects WHERE tenant=? AND kind='findings' "
                                  "AND json_extract(body,'$.origin')='sbom' "
                                  "AND json_extract(body,'$.asset_id')=? AND json_extract(body,'$.source')=? LIMIT ?",
                                  (p['tenant'],asset['id'],source,MAX_TRACKED+1)):
                obj=json.loads(row['body'])
                key=(obj['package'],obj['vulnerability_id'])
                require(key not in tracked,'provenance_error','Нарушена уникальность находок',409)
                tracked[key]=obj
            keys=set(tracked)|{key for key,entry in entries.items()
                               if versions.get(key[0],set()) & set(entry['affected_versions'])}
            require(len(keys)<=MAX_TRACKED,'reconciliation_limit','Лимит 500 находок на актив/источник',429)
            results={'created':[],'updated':[],'reopened':[],'fixed_candidates':[],
                     'not_observed':[],'unknown':[],'component_count':len(components),'feed_fresh':fresh}
            scan=self.store.base(p,asset_id=asset['id'],mapping_id=mapping_id,feed_id=feed_id,
                                 feed_sha256=feed['feed_sha256'],source=source,scan_id=external_id,
                                 observed_at=observed,format=layout,document=body['document'],
                                 document_sha256=digest(body['document']),payload_sha256=payload_sha,
                                 component_count=len(components),components=components,feed_fresh=fresh,trust='scanner-import-unverified')
            scan['id']=object_id
            for key in sorted(keys):
                previous=tracked.get(key)
                entry=entries.get(key)
                installed=versions.get(key[0],set())
                matching=previous is None or previous['last_affected_feed_id']==feed_id
                state=assess(installed,entry,matching,fresh)
                finding_id=identifier(p['tenant'],'finding',asset['id'],source,*key)
                observation={'scan_id':object_id,'observed_at':observed,'document_sha256':scan['document_sha256'],
                             'feed_id':feed_id,'feed_sha256':feed['feed_sha256'],'state':state,
                             'versions':sorted(installed)}
                if previous is None:
                    # Only actual matches create findings, never absent/unknown packages.
                    finding=self.store.base(p,origin='sbom',package=key[0],source=source,asset_id=asset['id'],
                        external_id='sbom:'+digest([source,*key]),vulnerability_id=key[1],
                        component=key[0],status='open',owner='',due_date=None,history=[],
                        evidence_id=None,fix_confirmation=None,verification='sbom-fixture-match-unverified')
                    finding['id']=finding_id
                    results['created'].append(finding_id)
                else:
                    require(previous['id']==finding_id,'provenance_error','Идентификатор находки не совпадает',409)
                    finding=previous
                    finding['version']+=1
                    results['updated'].append(finding_id)
                reopened=state=='observed' and finding['status']=='fixed'
                if reopened:
                    results['reopened'].append(finding_id)
                    finding.update(status='investigating',evidence_id=None,fix_confirmation=None,
                                   verification='sbom-fixture-match-unverified')
                if state=='observed':
                    affected=sorted(installed & set(entry['affected_versions']))
                    finding.update(title=entry['title'],severity=entry['severity'],component_version=affected[0],
                                   last_affected_at=observed,last_affected_feed_id=feed_id,last_affected_scan_id=object_id,
                                   affected_versions=affected,verification='sbom-fixture-match-unverified')
                elif state=='fixed_candidate':
                    results['fixed_candidates'].append(finding_id)
                else:
                    results[state].append(finding_id)
                finding.update(observed_at=observed,observation=observation,observation_sha256=digest(observation),
                               import_sha256=payload_sha)
                finding['history'].append({'time':utc(),'actor':p['subject'],'action':'reobserved' if previous else 'imported',
                                           'scan_id':object_id,'state':state,'reopened':reopened})
                self.store.put(db,p,'findings',finding,'finding.reobserved' if previous else 'finding.sbom_imported')
            scan['results']=results
            self.store.put(db,p,'posture_scan',scan,KINDS['scans'][1])
            head= head or (self.store.base(p,asset_id=asset['id'],source=source)|{'id':head_id,'version':0})
            head.update(version=head['version']+1,observed_at=observed,scan_id=object_id)
            self.store.put(db,p,'posture_head',head,'posture.scan_head.updated')
            return {'id':object_id,'duplicate':False,**results}

    def confirm(self,db,p,finding,evidence,scan_id,owner):
        require(isinstance(scan_id,str) and len(scan_id)<=200,'missing_scan','Нужен ID подтверждающего скана',422)
        observation=finding.get('observation',{})
        require(observation.get('scan_id')==scan_id and observation.get('state')=='fixed_candidate'
                and digest(observation)==finding.get('observation_sha256'),
                'fix_unconfirmed','Последнее наблюдение не подтверждает исправление',422)
        scan=self._immutable(db,p,'scans',scan_id)
        require(finding['id']==identifier(p['tenant'],'finding',finding['asset_id'],finding['source'],
                                          finding['package'],finding['vulnerability_id'])
                and scan['asset_id']==finding['asset_id'] and scan['source']==finding['source']
                and scan['document_sha256']==observation['document_sha256']
                and scan['document_sha256']==digest(scan['document'])
                and scan['feed_id']==finding['last_affected_feed_id'] and scan['feed_id']==observation['feed_id']
                and scan['observed_at']==observation['observed_at']
                and finding['id'] in scan['results']['fixed_candidates'],
                'provenance_error','Скан не соответствует находке',409)
        head_id=identifier(p['tenant'],'head',finding['asset_id'],finding['source'])
        head=self.store.raw_object(db,p['tenant'],'posture_head',head_id)
        require(head is not None and head['scan_id']==scan_id,'stale_scan','Нужен последний скан источника',409)
        mapping=self._immutable(db,p,'cmdb',scan['mapping_id'])
        require(mapping['mapping']['asset_id']==finding['asset_id'] and
                mapping['mapping_sha256']==digest(mapping['mapping']),
                'provenance_error','CMDB привязка не соответствует скану',409)
        feed=self._immutable(db,p,'feeds',scan['feed_id'])
        feed_data=normalize_feed(feed['fixture'])
        require(feed['feed_sha256']==digest(feed['fixture'])==scan['feed_sha256']==observation['feed_sha256'],
                'provenance_error','Fixture не соответствует скану',409)
        entry=next((e for e in feed_data['entries'] if e['package']==finding['package']
                    and e['vulnerability_id']==finding['vulnerability_id']),None)
        affected=self._immutable(db,p,'scans',finding['last_affected_scan_id'])
        affected_mapping=self._immutable(db,p,'cmdb',affected['mapping_id'])
        require(affected_mapping['mapping']['asset_id']==finding['asset_id'] and
                affected_mapping['mapping_sha256']==digest(affected_mapping['mapping']),
                'provenance_error','CMDB привязка исходного скана не соответствует находке',409)
        _,affected_components=parse_inventory(affected['document'])
        original_versions=inventory_versions(affected_components).get(finding['package'],set())
        require(entry is not None and affected['asset_id']==finding['asset_id']
                and affected['source']==finding['source'] and affected['feed_id']==feed['id']
                and affected['observed_at']==finding['last_affected_at']
                and affected['document_sha256']==digest(affected['document'])
                and original_versions & set(entry['affected_versions']),
                'provenance_error','Не подтверждено исходное affected-наблюдение',409)
        _,components=parse_inventory(scan['document'])
        installed=inventory_versions(components).get(finding['package'],set())
        fresh=0<=seconds(scan['observed_at'])-seconds(feed_data['issued_at'])<=MAX_FEED_AGE
        require(assess(installed,entry,True,fresh)=='fixed_candidate' and sorted(installed)==observation['versions'],
                'fix_unconfirmed','Нет явной исправленной версии в fixture',422)
        plans=[timestamp(h['time']) for h in finding['history'] if h.get('to') in ('remediation_planned','mitigated')]
        require(scan['observed_at']>finding['last_affected_at'] and (not plans or scan['observed_at']>=max(plans))
                and -300<=time.time()-seconds(scan['observed_at'])<=MAX_CONFIRM_AGE,
                'stale_scan','Нужен свежий скан после плана исправления и последнего affected-наблюдения',422)
        require(p['subject'] not in {scan['created_by'],finding['owner'],owner},
                'independent_review_required','Проверяющий должен отличаться от импортера и ответственного',403)
        require(evidence['created_by']!=scan['created_by'] and timestamp(evidence['created_at'])>=timestamp(scan['created_at']),
                'missing_evidence','Нужно новое доказательство от другого участника после импорта скана',422)
        self._audited_body(db,p,evidence,'evidence.acquired')
        try:
            raw=base64.b64decode(evidence['content_base64'],validate=True)
            valid=len(raw)==evidence['size'] and hashlib.sha256(raw).hexdigest()==evidence['sha256']
        except (KeyError,TypeError,ValueError,binascii.Error):
            valid=False
        require(valid,'provenance_error','Целостность доказательства не подтверждена',409)
        return {'scan_id':scan_id,'affected_scan_id':affected['id'],'feed_id':feed['id'],'document_sha256':scan['document_sha256'],
                'feed_sha256':feed['feed_sha256'],'observation_sha256':finding['observation_sha256'],
                'evidence_id':evidence['id'],'evidence_sha256':evidence['sha256'],
                'reviewed_by':p['subject'],'reviewed_at':utc(),'trust':'independent-lab-review-unverified-source'}
