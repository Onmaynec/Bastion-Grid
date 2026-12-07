"""Generate the lab OpenAPI contract without external dependencies."""
import json
from copy import deepcopy
from pathlib import Path
from release_version import version_tag

S = {'type': 'string', 'minLength': 1, 'maxLength': 200}
I = {'type': 'integer'}
def obj(properties, required=()):
    return {'type': 'object', 'additionalProperties': False, 'properties': properties, 'required': list(required)}
def enum(*values):
    return {'type': 'string', 'enum': list(values)}
def ref(name):
    return {'$ref': '#/components/schemas/'+name}

schemas = {
    'Error': obj({k: {'type':'string'} for k in ['error_code','message','request_id','trace_id','version']},
                 ['error_code','message','request_id','trace_id','version']),
    'AssetInput': obj({'hostname': S, 'os': S, 'owner': S, 'group': S,
                       'sensitivity': enum('public','internal','confidential','restricted'),
                       'criticality': {'type':'integer','minimum':1,'maximum':5}, 'heartbeat_interval_seconds': {'type':'integer','minimum':5,'maximum':3600,'default':60}}, ['hostname','os']),
    'RuleInput': obj({'name': S, 'field': enum('event_type','outcome','process_name','severity'),
                     'operator': enum('eq','gte','contains'), 'value': {'type':['string','number']},
                     'severity': enum('low','medium','high','critical'), 'technique': {'type':'string','maxLength':40}},
                    ['name','field','operator','value']),
    'Event': obj({'event_id': S, 'source_id': S, 'asset_id': S, 'event_time': {'type':'string','format':'date-time'},
                  'schema_version': {'type':'integer','enum':[1,2]}, 'attributes': {'type':'object','maxProperties':32}},
                 ['event_id','source_id','asset_id','event_time','schema_version','attributes']),
    'Batch': obj({'events': {'type':'array','minItems':1,'maxItems':100,'items':ref('Event')}}, ['events']),
    'Search': obj({'limit': {'type':'integer','minimum':1,'maximum':100,'default':50},
                   'after': {'type':'integer','minimum':0,'default':0}, 'event_type': S}),
    'CaseInput': obj({'title':S,'owner':S,'alert_id':S}, ['title','owner','alert_id']),
    'Transition': obj({'status': enum('NEW','TRIAGE','INVESTIGATING','CONTAINED','RECOVERING','RESOLVED','CLOSED'),
                       'reason': {'type':'string','minLength':1,'maxLength':2000}}, ['status','reason']),
    'ResponseInput': obj({'asset_id':S,'case_id':S,'action':enum('collect_metadata','isolate_host','release_isolation'),
                          'reason':{'type':'string','minLength':1,'maxLength':2000},
                          'ttl_seconds': {'type':'integer','minimum':30,'maximum':900,'default':300}},
                         ['asset_id','case_id','action','reason']),
    'EvidenceInput': obj({'case_id':S,'name':S,'content':{'type':'string','minLength':1,'maxLength':65536}},
                         ['case_id','name','content']),
    'SessionInput': obj({'token':S}, ['token']),
    'Empty': obj({}),
    'Resource': {'type':'object','required':['id','tenant_id','version','created_at','created_by'],
                 'properties': {'id':{'type':'string','format':'uuid'},'tenant_id':S,'version':{'type':'integer','minimum':1},
                                'created_at':{'type':'string','format':'date-time'},'created_by':S},
                 'additionalProperties':True},
    'Collection': {'type':'object','required':['items','limit'],'properties':{'items':{'type':'array','items':{'type':'object'}},
                                                                             'limit':{'type':['integer','null']}}},
    'Ack': obj({'accepted':{'type':'array','items':I},'duplicates':{'type':'array','items':I},
                'durable':{'const':True},'detection_complete':{'const':False}},
               ['accepted','duplicates','durable','detection_complete']),
    'SearchResult': obj({'items':{'type':'array','items':{'type':'object'}},'next_cursor':{'type':['integer','null']},
                         'order':{'const':'ingest_sequence'}}, ['items','next_cursor','order']),
    'Replay': obj({'rule_id':S,'rule_version':I,'matched_sequences':{'type':'array','items':I},'scanned':I,
                   'dry_run':{'const':True}}, ['rule_id','rule_version','matched_sequences','scanned','dry_run']),
    'Bundle': {'type':'object','required':['format','tenant_id','evidence','audit','checkpoint','signature','trust'],
               'properties': {'format':{'const':'bastion-evidence-v2'},'tenant_id':S,'evidence':{'type':'array','items':ref('Resource')},
                              'audit':{'type':'array','items':{'type':'object'}},'checkpoint':S,'signature':{'type':'null'},
                              'trust':{'const':'unanchored-local-hash-chain'}}},
    'Session': {'type':'object','required':['subject','role','tenant','csrf'],
                'properties':{'subject':S,'role':S,'tenant':S,'csrf':{'type':['string','null']},'profile':S,'auth_method':enum('lab','oidc'),'acr':{'type':['string','null']},'auth_time':{'type':['number','null']}}},
    'Logout': obj({'logged_out':{'const':True}}, ['logged_out']),
}
schemas['Event']['allOf'] = [{'if':{'properties':{'schema_version':{'const':2}}},
    'then':{'properties':{'attributes':{'required':['event_type'],'properties':{
        'event_type':{'type':'string','pattern':r'^[a-z][a-z0-9_.-]{0,63}$'}}}}}}]
schemas['DeliveryCounts']=obj({state:{'type':'integer','minimum':0} for state in
    ('pending','leased','retry','dead','done')},('pending','leased','retry','dead','done'))
schemas['DeliveryDead']=obj({'stream':enum('audit','event'),'seq':I,'attempts':I,
    'error_code':S,'revision':I},('stream','seq','attempts','error_code','revision'))
schemas['DeliveryStatus']=obj({'tenant':S,'counts':obj({'audit':ref('DeliveryCounts'),'event':ref('DeliveryCounts')},('audit','event')),
    'bound':{'type':'boolean'},'dead_letters':{'type':'array','maxItems':100,'items':ref('DeliveryDead')},
    'max_attempts':{'const':5}},('tenant','counts','bound','dead_letters','max_attempts'))
schemas['Predicate'] = obj({'field':enum('event_type','outcome','process_name','severity'),
    'operator':enum('eq','gte','contains'),'value':{'type':['string','number']}}, ['field','operator','value'])
schemas['RuleInput']['required'] = ['name']
schemas['RuleInput']['properties'].update({'conditions':{'type':'array','minItems':1,'maxItems':8,'items':ref('Predicate')},'match':enum('all','any')})
schemas['RuleInput']['oneOf'] = [
    {'required':['field','operator','value'],'not':{'anyOf':[{'required':['conditions']},{'required':['match']}]}},
    {'required':['conditions'],'not':{'anyOf':[{'required':['field']},{'required':['operator']},{'required':['value']}]}}]
schemas['Search']['properties'].update({k:S for k in ['source_id','asset_id','outcome']})
schemas['Search']['properties'].update({k:{'type':'string','format':'date-time'} for k in ['time_from','time_to']})
schemas['RuleFixtures'] = obj({'fixtures':{'type':'array','minItems':1,'maxItems':100,
    'items':obj({'attributes':{'type':'object','maxProperties':32},'expected':{'type':'boolean'}}, ['attributes','expected'])}}, ['fixtures'])
schemas['FixtureResult'] = obj({'rule_id':S,'rule_version':I,'dry_run':{'const':True},'passed':I,'total':I,
    'results':{'type':'array','items':obj({'index':I,'matched':{'type':'boolean'},'expected':{'type':'boolean'},
        'passed':{'type':'boolean'},'conditions':{'type':'array','items':{'type':'boolean'}}},
        ['index','matched','expected','passed','conditions'])}}, ['rule_id','rule_version','dry_run','passed','total','results'])
schemas['ResponseResolution'] = obj({'reason':{'type':'string','minLength':1,'maxLength':2000}}, ['reason'])
schemas['FindingInput'] = obj({k:S for k in ['external_id','asset_id','title','component','component_version','vulnerability_id']} | {'severity':enum('info','low','medium','high','critical')}, ['external_id','asset_id','title','component','component_version','vulnerability_id','severity'])
schemas['FindingImport'] = obj({'source':S,'observed_at':{'type':'string','format':'date-time'},'findings':{'type':'array','minItems':1,'maxItems':100,'items':ref('FindingInput')}}, ['source','observed_at','findings'])
schemas['FindingImportResult'] = obj({'created':{'type':'array','items':S},'duplicates':{'type':'array','items':S},'atomic':{'const':True}}, ['created','duplicates','atomic'])
schemas['FindingWorkflow'] = obj({'status':enum('open','investigating','remediation_planned','mitigated','accepted','fixed','false_positive'),'owner':S,'due_date':{'type':['string','null'],'format':'date'},'reason':{'type':'string','minLength':1,'maxLength':2000},'evidence_id':S}, ['status','owner','due_date','reason'])
schemas['FindingWorkflow']['properties']['verification_scan_id']=S | {'description':'Для fixed SBOM: последний подходящий скан, независимый просмотр и свежее evidence'}
schemas['CMDBBinding']=obj({k:S for k in ('namespace','external_id','asset_id')},('namespace','external_id','asset_id'))
versions={'type':'array','maxItems':100,'uniqueItems':True,'items':S}
schemas['CVEFixtureEntry']=obj({'vulnerability_id':S,'package':S,'title':S,'severity':enum('info','low','medium','high','critical'),
    'affected_versions':versions|{'minItems':1},'fixed_versions':versions},('vulnerability_id','package','title','severity','affected_versions','fixed_versions'))
schemas['CVEFixture']=obj({'revision':S,'issued_at':{'type':'string','format':'date-time'},
    'entries':{'type':'array','minItems':1,'maxItems':100,'items':ref('CVEFixtureEntry')}},('revision','issued_at','entries'))
schemas['SBOMScanInput']=obj({k:S for k in ('mapping_id','feed_id','source','scan_id')}|{
    'observed_at':{'type':'string','format':'date-time'},'document':{'type':'object','description':'CycloneDX 1.5–1.7 JSON или SPDX 2.3 JSON; простой точный PURL, до 250 компонентов. Весь envelope до 256 KiB.'}},
    ('mapping_id','feed_id','source','scan_id','observed_at','document'))
receipt_arrays={k:{'type':'array','items':S} for k in ('created','updated','reopened','fixed_candidates','not_observed','unknown')}
schemas['SBOMScanReceipt']=obj(receipt_arrays|{'id':S,'duplicate':{'type':'boolean'},'component_count':{'type':'integer','minimum':0,'maximum':250},
    'feed_fresh':{'type':'boolean'}},(*receipt_arrays,'id','duplicate','component_count','feed_fresh'))
schemas['SBOMRecordList']=obj({'items':{'type':'array','maxItems':50,'items':ref('Resource')},'limit':{'type':'integer','minimum':1,'maximum':50},
    'next_cursor':{'type':['string','null']}},('items','limit','next_cursor'))
schemas['FindingList'] = obj({'items':{'type':'array','items':ref('Resource')},'limit':{'const':500},'priority_model':{'const':'severity-weight-times-asset-criticality'}}, ['items','limit','priority_model'])
schemas.update({
    'AccessPolicy': obj({'groups': {'type':'array','minItems':1,'maxItems':50,'uniqueItems':True,
                                   'items':{'type':'string','minLength':1,'maxLength':100}},
                         'max_sensitivity': enum('public','internal','confidential','restricted'),
                         'assigned_only': {'type':'boolean'}}, ['groups','max_sensitivity','assigned_only']),
    'IdentityInput': obj({'subject': {'type':'string','minLength':1,'maxLength':100},
                         'role':enum('admin','analyst','lead','auditor','collector'),
                         'ttl_seconds':{'type':'integer','minimum':60,'maximum':86400},
                         'policy':ref('AccessPolicy')}, ['subject','role','ttl_seconds','policy']),
    'Identity': {'type':'object','required':['id','subject','role','expires','revoked','version','policy','status'],
                 'properties':{'id':S,'subject':S,'role':S,'expires':{'type':'number'},'revoked':{'type':'integer'},
                               'version':I,'auth_method':enum('lab','oidc'),'policy':ref('AccessPolicy'),'status':enum('active','revoked','expired'),
                               'token':{'type':'string','description':'Показывается один раз при issue/rotate'},
                               'token_display':{'const':'once'}}},
    'RotateIdentity': obj({'ttl_seconds':{'type':'integer','minimum':60,'maximum':86400}}, ['ttl_seconds']),
    'RevokeIdentity': obj({'reason':{'type':'string','minLength':1,'maxLength':1000}}, ['reason']),
    'ChangePolicy': obj({'policy':ref('AccessPolicy')}, ['policy']),
    'SessionList': obj({'items':{'type':'array','items':{'type':'object',
                        'required':['id','subject','role','created_at','last_seen','expires'],
                        'properties':{'id':S,'subject':S,'role':S,'created_at':{'type':'number'},
                                      'last_seen':{'type':'number'},'expires':{'type':'number'},'auth_method':enum('lab','oidc'),
                                      'acr':{'type':['string','null']},'auth_time':{'type':['number','null']}}}}}, ['items']),
    'IdentityList': obj({'items':{'type':'array','items':ref('Identity')}}, ['items']),
    'RevokedSession': obj({'revoked':{'const':True}}, ['revoked']),
})
schemas.update({
    'SourceInput': obj({'name':S,'source_id':S,'collector_id':S,
                        'asset_ids':{'type':'array','minItems':1,'maxItems':100,'uniqueItems':True,'items':S}},
                       ['name','source_id','collector_id','asset_ids']),
    'Source': {'type':'object','required':['id','name','source_id','collector_id','asset_ids','enabled','version',
                                         'created_at','last_seen','accepted_count','duplicate_count'],
               'properties':{'id':S,'name':S,'source_id':S,'collector_id':S,'asset_ids':{'type':'array','items':S},
                             'enabled':{'type':'integer','enum':[0,1]},'version':I,'created_at':S,
                             'last_seen':{'type':['string','null']},'accepted_count':I,'duplicate_count':I}},
    'SourceList':obj({'items':{'type':'array','items':ref('Source')}},['items']),
    'SourceState':obj({'enabled':{'type':'boolean'},'reason':{'type':'string','minLength':1,'maxLength':1000}},
                      ['enabled','reason']),
    'QuotaInput':obj({'max_events_per_minute':{'type':'integer','minimum':1,'maximum':1000000},
                     'max_bytes_per_day':{'type':'integer','minimum':1024,'maximum':107374182400},
                     'max_pending':{'type':'integer','minimum':1,'maximum':1000000}},
                    ['max_events_per_minute','max_bytes_per_day','max_pending']),
    'Health':{'type':'object','required':['counts','stored_events','stored_event_bytes','oldest_pending_seconds','worker','quotas',
                                       'profile','automatic_attempts','status','capacity'],
              'properties':{'counts':obj({k:I for k in ['pending','retry','dead','done']}, ['pending','retry','dead','done']),
                            'stored_events':I,'stored_event_bytes':I,'capacity':obj({'max_stored_events':I,'max_event_bytes':I,'status':enum('available','full')},('max_stored_events','max_event_bytes','status')),'oldest_pending_seconds':{'type':['number','null']},
                            'worker':{'type':['object','null'],'properties':{'last_attempt':{'type':'number'},
                                  'last_success':{'type':['number','null']},'last_error_code':{'type':['string','null']}}},
                            'quotas':ref('Quotas'),'profile':enum('local-sqlite','local-postgresql'),'automatic_attempts':{'const':3},
                            'status':enum('ok','backlog','degraded')}},
    'DeadLetters':obj({'items':{'type':'array','items':obj({'seq':I,'source_id':S,'event_id':S,'attempts':I,
                        'error_code':S,'work_revision':I,'accepted_at':{'type':'number'}},
                       ['seq','source_id','event_id','attempts','error_code','work_revision','accepted_at'])},
                       'next_cursor':{'type':['integer','null']}}, ['items','next_cursor']),
    'RetryDead':obj({'reason':{'type':'string','minLength':1,'maxLength':1000}},['reason']),
    'Requeued':obj({'sequence':I,'state':{'const':'pending'},'version':I},['sequence','state','version']),
})
schemas['Quotas']=obj(schemas['QuotaInput']['properties'] | {'version':I},
                     ['max_events_per_minute','max_bytes_per_day','max_pending','version'])
paths={}
def endpoint(path,method,summary,request=None,response='Resource',version=False,key=False,anonymous=False):
    op={'operationId':method+'_'+path.replace('/','_').replace('{','').replace('}',''), 'summary':summary,
        'responses':{'200':{'description':'Операция завершена','content':{'application/json':{'schema':ref(response)}}},
                     **{str(code):{'description':msg,'content':{'application/json':{'schema':ref('Error')}}}
                        for code,msg in [(400,'Неверный запрос'),(401,'Нет действующей сессии'),(403,'Доступ запрещён'),
                                         (404,'Объект не найден'),(409,'Конфликт'),(413,'Слишком большой запрос'),
                                         (415,'Неверный Content-Type'),(422,'Нарушение политики'),(428,'Нет If-Match'),
                                         (429,'Rate limit'),(503,'Сервис недоступен')]}},
        'security':[] if anonymous else [{'bearerAuth':[]},{'sessionCookie':[]}]}
    params=[]
    if '{id}' in path:
        params.append({'name':'id','in':'path','required':True,'schema':S})
    if version:
        params.append({'name':'If-Match','in':'header','required':True,'schema':{'type':'string','example':'"1"'}})
    if key:
        params.append({'name':'Idempotency-Key','in':'header','required':True,'schema':{'type':'string','maxLength':128}})
    if method!='get' and not anonymous:
        params.append({'name':'X-CSRF-Token','in':'header','required':False,'schema':S,
                       'description':'Обязателен при cookie session. Bearer принимается только без Origin.'})
    if params: op['parameters']=params
    if request: op['requestBody']={'required':True,'content':{'application/json':{'schema':ref(request)}}}
    paths.setdefault('/api/v1/'+path,{})[method]=op

for name in ('Collection','FindingList','IdentityList','SessionList','SourceList'):
    schemas[name]['properties'].update({
        'limit': {'type':'integer','minimum':1,'maximum':500},
        'next_cursor': {'type':['string','integer','null']} if name=='Collection' else {'type':['string','null']}})
    schemas[name]['required'] = list(dict.fromkeys(schemas[name]['required']+['limit','next_cursor']))

schemas['Overview'] = obj({'counts': obj({k: {'type':'integer','minimum':0} for k in ('assets','alerts','open_cases','pending_responses')}, ('assets','alerts','open_cases','pending_responses')), 'recent_alerts': {'type':'array','maxItems':6,'items':ref('Resource')}}, ('counts','recent_alerts'))
endpoint('overview','get','Полные счётчики видимых объектов и последние шесть оповещений',response='Overview')
for collection in ['assets','rules','alerts','cases','responses','evidence','audit']:
    endpoint(collection,'get','Список '+collection,response='Collection')
for path,request in [('assets','AssetInput'),('rules','RuleInput'),('cases','CaseInput'),('responses','ResponseInput'),('evidence','EvidenceInput')]:
    endpoint(path,'post','Создание '+path,request,key=path=='cases')
endpoint('events/ingest','post','Durable ACK локального хранилища','Batch','Ack')
endpoint('events/search','post','Курсор по порядку приёма','Search','SearchResult')
endpoint('rules/{id}/publish','post','Независимая публикация','Empty',version=True)
endpoint('rules/{id}/test','post','Проверка 1–100 примеров без записи алертов','RuleFixtures','FixtureResult')
endpoint('rules/{id}/replay','post','Replay до 10 000 событий без алертов','Empty','Replay')
endpoint('cases/{id}/status','patch','Переход состояния кейса','Transition',version=True)
endpoint('responses/{id}/reject','post','Отказ независимого согласующего с причиной','ResponseResolution','Resource',version=True)
endpoint('responses/{id}/cancel','post','Отмена инициатором или руководителем','ResponseResolution','Resource',version=True)
endpoint('posture/imports','post','Атомарный импорт 1–100 находок','FindingImport','FindingImportResult')
endpoint('posture/findings','get','Находки в доступном scope по приоритету',response='FindingList')
endpoint('posture/findings/{id}/workflow','post','Состояние и план исправления','FindingWorkflow','Resource',version=True)
for route,request,label in [('cmdb','CMDBBinding','CMDB привязки'),('feeds','CVEFixture','Локальные CVE fixtures'),('scans','SBOMScanInput','Импортированные SBOM')]:
    path='posture/'+route
    endpoint(path,'get',label+' (метаданные)',response='SBOMRecordList')
    paths['/api/v1/'+path]['get']['parameters']=[
        {'name':'after','in':'query','schema':{'type':'string','maxLength':200}},
        {'name':'limit','in':'query','schema':{'type':'integer','minimum':1,'maximum':50,'default':50}}]
    endpoint(path,'post',label+' (неизменяемые записи)',request,'SBOMScanReceipt' if route=='scans' else 'Resource')
    endpoint(path+'/{id}','get',label+' (документ и происхождение)',response='Resource')
endpoint('responses/{id}/approvals','post','Независимый голос согласования','Empty',version=True)
endpoint('evidence/export','get','Исходный экспорт без подписи; независимое закрепление выполняется offline через evidence-vault',response='Bundle')
endpoint('session','post','Лабораторный вход','SessionInput','Session',anonymous=True)
endpoint('session','get','Текущий сеанс',response='Session')
endpoint('logout','post','Завершить текущий сеанс','Empty','Logout')
endpoint('identities','get','Учётные записи текущего тенанта без ключей',response='IdentityList')
endpoint('identities','post','Выдать лабораторный ключ один раз','IdentityInput','Identity')
endpoint('identities/{id}/rotate','post','Отозвать старый ключ и сеансы, выдать новый','RotateIdentity','Identity',version=True)
endpoint('identities/{id}/revoke','post','Отозвать доступ и закрыть сеансы','RevokeIdentity','Identity',version=True)
endpoint('identities/{id}/policy','post','Изменить атрибуты доступа и закрыть сеансы','ChangePolicy','Identity',version=True)
endpoint('sessions','get','Собственные сеансы или все сеансы для полного admin',response='SessionList')
endpoint('sessions/{id}/revoke','post','Завершить один разрешённый сеанс','Empty','RevokedSession')
endpoint('telemetry/sources','get','Зарегистрированные источники тенанта',response='SourceList')
endpoint('telemetry/sources','post','Привязать источник к collector и активам','SourceInput','Source')
endpoint('telemetry/sources/{id}/state','post','Приостановить или возобновить источник','SourceState','Source',version=True)
endpoint('telemetry/outbox','get','Метаданные доставки event/audit без payload',response='DeliveryStatus')
endpoint('telemetry/health','get','Состояние локального конвейера',response='Health')
endpoint('telemetry/quotas','get','Действующие квоты тенанта',response='Quotas')
endpoint('telemetry/quotas','post','Транзакционно изменить квоты','QuotaInput','Quotas',version=True)
endpoint('telemetry/dead-letters','get','Метаданные ошибок без raw payload',response='DeadLetters')
paths['/api/v1/telemetry/dead-letters']['get']['parameters']=[
    {'name':'after','in':'query','schema':{'type':'integer','minimum':0,'default':0}},
    {'name':'limit','in':'query','schema':{'type':'integer','minimum':1,'maximum':100,'default':50}},
]
endpoint('telemetry/dead-letters/{id}/retry','post','Повторить обработку без изменения исходного события',
         'RetryDead','Requeued',version=True)

for route in ['assets','rules','alerts','cases','responses','evidence','audit',
              'identities','sessions','posture/findings','telemetry/sources']:
    paths['/api/v1/'+route]['get']['parameters'] = [
        {'name':'after','in':'query','schema':{'type':'integer','minimum':0} if route=='audit' else {'type':'string','maxLength':200}},
        {'name':'limit','in':'query','schema':{'type':'integer','minimum':1,'maximum':500,'default':500}},
    ]
schemas['OIDCConfig']=obj({'enabled':{'type':'boolean'}},['enabled'])
schemas['OIDCStart']=obj({'authorization_url':{'type':'string','format':'uri'}},['authorization_url'])
schemas['Empty']=obj({},[])
schemas['OIDCStartInput']=obj({'reauth':{'type':'boolean','default':False}},[])
endpoint('oidc/config','get','Настройки входа',response='OIDCConfig',anonymous=True)
endpoint('oidc/start','post','Начать одноразовый OIDC Code + PKCE',request='OIDCStartInput',response='OIDCStart',anonymous=True)
endpoint('oidc/callback','get','Callback провайдера; 303 на консоль или страницу ошибки',response='Empty',anonymous=True)
callback=paths['/api/v1/oidc/callback']['get']
del callback['responses']['200']
callback['responses']['303']={'description':'Сеанс создан или вход отклонён; перенаправление на локальный UI',
                              'headers':{'Location':{'schema':{'type':'string'}}}}
callback['parameters']=[{'name':key,'in':'query','required':key=='state','schema':{'type':'string'}}
                        for key in ('state','code','iss','session_state','error','error_description','error_uri')]
for item in paths.values():
    for operation in item.values():
        operation['responses']['429']['headers']={'Retry-After':{'schema':{'type':'integer'},
            'description':'Рекомендуемый интервал повторного запроса в секундах; это не обещание освобождения квоты.'}}
schemas['Liveness'] = obj({'status':{'const':'ok'},'version':S,'profile':{'const':'local-lab'},
                           'storage':enum('sqlite','postgresql')},('status','version','profile','storage'))
schemas['Readiness'] = obj({'status':enum('ready','not_ready'),'checks':obj({
    'storage':enum('ok','unavailable'),'queue':enum('ok','stale','unknown'),
    'worker':enum('ok','starting','stalled','error','stopped'),
    'disk':enum('ok','low','unknown','not_applicable')},('storage','queue','worker','disk'))},('status','checks'))
def probe(summary, schema, degraded=False):
    responses = {'200':{'description':'Успешная проверка','content':{'application/json':{'schema':ref(schema)}}},
                 '400':{'description':'Недопустимый Host','content':{'application/json':{'schema':ref('Error')}}},
                 '403':{'description':'Недопустимый Origin','content':{'application/json':{'schema':ref('Error')}}},
                 '429':{'description':'Ограничение соединений','content':{'application/json':{'schema':ref('Error')}}},
                 '503':{'description':'Перегрузка или неготовность','content':{'application/json':{
                     'schema':{'oneOf':[ref(schema),ref('Error')]} if degraded else ref('Error')}}}}
    return {'get':{'summary':summary,'security':[],'responses':responses}}
paths['/healthz'] = probe('Живость HTTP-процесса (без проверки БД)','Liveness')
paths['/readyz'] = probe('Готовность БД, worker, очереди и резерва SQLite','Readiness',True)
contract={'openapi':'3.1.0','info':{'title':'BASTION GRID local lab API','version':version_tag()[1:],
 'description':'Контракт реализованного лабораторного подмножества. Отличия маршрутов от целевого RFP — ADR-004. Не production API.'},
 'servers':[{'url':'http://127.0.0.1:8080'}], 'paths':paths,
 'components':{'schemas':schemas,'securitySchemes':{'bearerAuth':{'type':'http','scheme':'bearer'},
              'sessionCookie':{'type':'apiKey','in':'cookie','name':'bg_session'}}}}
# Separate HTTPS ingress contract. No bearer/cookie schemes are offered on this listener.
gateway_schemas = {name:deepcopy(schemas[name]) for name in ('Event','Batch','Ack')}
gateway_schemas.update({
    'GatewayError':obj({k:{'type':'string'} for k in ('error_code','message','request_id')},
                        ('error_code','message','request_id')),
    'EnrollInput':obj({'code':{'type':'string','minLength':1,'maxLength':128}},('code',)),
    'Enrolled':obj({'enrolled':{'const':True},'collector_id':S},('enrolled','collector_id')),
    'Registry':obj({'schemas':{'type':'array','items':obj({'version':I,'schema':{'type':'object'},
        'max_bytes':{'const':16384}},('version','schema','max_bytes'))}},('schemas',))
})
def gateway_op(summary, response, request=None):
    op={'summary':summary,'security':[{'mutualTLS':[]}],
        'responses':{'200':{'description':'Успешно','content':{'application/json':{'schema':ref(response)}}},
            **{str(code):{'description':'Запрос отклонён','content':{'application/json':{'schema':ref('GatewayError')}}}
               for code in (400,401,403,404,409,413,415,422,429,500,503)}}}
    op['responses']['429']['headers']={'Retry-After':{'schema':{'type':'integer'}}}
    if request:
        op['requestBody']={'required':True,'content':{'application/json':{'schema':ref(request)}}}
    return op
gateway_contract={'openapi':'3.1.0','info':{'title':'BASTION GRID mTLS Gateway','version':version_tag()[1:],
    'description':'Только локальный TLS listener; handshake failure не является HTTP ошибкой.'},
    'servers':[{'url':'https://127.0.0.1:8443'}],
    'paths':{
        '/api/v1/gateway/enroll':{'post':gateway_op('Одноразовое подключение сертификата','Enrolled','EnrollInput')},
        '/api/v1/gateway/schemas':{'get':gateway_op('Версии схем','Registry')},
        '/api/v1/events/ingest':{'post':gateway_op('Durable ACK после commit','Ack','Batch')}},
    'components':{'securitySchemes':{'mutualTLS':{'type':'mutualTLS'}},'schemas':gateway_schemas}}
if __name__=='__main__':
    Path('spec/openapi.json').write_text(json.dumps(contract,ensure_ascii=False,indent=2)+'\n', encoding='utf-8', newline='\n')
    Path('spec/gateway-openapi.json').write_text(json.dumps(gateway_contract,ensure_ascii=False,indent=2)+'\n',encoding='utf-8',newline='\n')
