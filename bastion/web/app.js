'use strict';
const $=id=>document.getElementById(id);
const escapeHtml=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const E=escapeHtml;
const oidcFailure=new URLSearchParams(location.search).get('oidc')==='failed';
let oidcEnabled=false,loginRevision=0,user=null,page='overview',data={},submit=null,eventQuery={},eventCursor=null,loadRevision=0,collectionCursors={};
const pages={findings:['◉','Уязвимости','Результаты сканирования и план исправлений'],overview:['◈','Обзор','Состояние локального контура и очередь расследований'],alerts:['◇','Оповещения','Объяснимые срабатывания опубликованных правил'],assets:['▣','Активы','Устойчивые идентификаторы и наблюдаемое состояние'],events:['≋','События','Устойчивый приём, дедупликация и поиск'],rules:['⌘','Правила','Черновики, независимая публикация и replay'],cases:['▤','Расследования','Кейсы, переходы состояний и доказательства'],responses:['⇄','Реагирование','Согласование заявок · выполнение на узлах отключено'],audit:['◎','Аудит','Цепочка целостности и экспорт доказательств'],identities:['⚿','Доступ','Учётные записи, границы доступа и ротация ключей'],sessions:['◷','Сеансы','Активные браузерные сеансы и принудительное завершение'],telemetry:['⇣','Телеметрия','Источники, квоты приёма и очередь ошибок обработки']};
async function api(path,method='GET',body,headers={}){const requestUser=user;let r=await fetch('/api/v1/'+path,{method,headers:{...(body!==undefined?{'Content-Type':'application/json'}:{}),...(user?.csrf?{'X-CSRF-Token':user.csrf}:{}),...headers},body:body!==undefined?JSON.stringify(body):undefined});let v=await r.json();if(!r.ok){if(r.status===401&&path!=='session'&&user===requestUser){leave();}throw Error(v.message||v.error_code);}return v;}
function collectionPath(key){return key==='findings'?'posture/findings':key==='sources'?'telemetry/sources':key;}
async function allItems(key){const items=[];let cursor=null;do{const p=await api(collectionPath(key)+(cursor===null?'':'?after='+encodeURIComponent(cursor)));items.push(...p.items);cursor=p.next_cursor;}while(cursor!==null);return {items};}
function notice(message){$('notice').textContent=message;$('notice').hidden=false;}
function button(label,action,id='',extra=''){return `<button class="ghost" data-action="${E(action)}" data-id="${E(id)}" ${extra}>${E(label)}</button>`;}
function badge(value){return `<span class="badge ${['high','critical','medium'].includes(value)?value:''}">${E(value)}</span>`;}
function table(headers,rows,empty='Данных пока нет'){return rows.length?`<div class="table-scroll"><table><thead><tr>${headers.map(h=>`<th>${E(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:`<div class="empty">${E(empty)}</div>`;}
function panel(title,content){return `<div class="panel"><div class="panel-heading"><h2>${E(title)}</h2></div>${content}</div>`;}
function fullScope(){return user?.policy?.groups.includes('*')&&user.policy.max_sensitivity==='restricted'&&!user.policy.assigned_only;}
async function enter(){ $('login').hidden=true;$('shell').hidden=false;$('reauth').hidden=user.auth_method!=='oidc';$('identity').textContent=`${user.tenant} / ${user.subject} · ${user.role}${user.auth_method==='oidc'?' · SSO':''}`;$('nav').innerHTML=Object.entries(pages).filter(([k])=>(k!=='identities'||(user.role==='admin'&&fullScope()))&&(k!=='telemetry'||(['admin','lead','auditor'].includes(user.role)&&fullScope()))).map(([k,v])=>`<button data-page="${k}">${v[0]}　${v[1]}</button>`).join('');await load();}
function leave(){
    loadRevision++;user=null;data={};eventQuery={};eventCursor=null;collectionCursors={};
    $('content').replaceChildren();$('identity').textContent='';
    $('modal').close();$('fields').replaceChildren();submit=null;
    $('shell').hidden=true;$('login').hidden=false;
}
async function load(){
    if(!user)return;
    const revision=++loadRevision,selected=page,principal=user;
    const current=()=>revision===loadRevision&&selected===page&&principal===user;
    $('notice').hidden=true;
    $('page-title').textContent=pages[selected][1]==='Обзор'?'Обзор безопасности':pages[selected][1];
    $('page-subtitle').textContent=pages[selected][2];
    $('breadcrumb').textContent='Центр безопасности / '+pages[selected][1];
    document.querySelectorAll('[data-page]').forEach(b=>b.classList.toggle('active',b.dataset.page===selected));
    $('content').innerHTML='<p class="muted">Загрузка данных…</p>';
    try{
        const next={},cursors={};
        const keys=['overview','events','telemetry'].includes(selected)?[]:[selected];
        await Promise.all(keys.map(async k=>{const r=await api(collectionPath(k));next[k]=r.items;cursors[k]=r.next_cursor;}));
        let cursor=null;
        if(selected==='overview'){next.overview=await api('overview');next.alerts=next.overview.recent_alerts;}
        if(selected==='telemetry'){
            const [health,sources,dead,outbox]=await Promise.all([api('telemetry/health'),api('telemetry/sources'),api('telemetry/dead-letters'),api('telemetry/outbox')]);
            next.telemetry={health,sources:sources.items,dead,outbox};cursors.sources=sources.next_cursor;
        }
        if(selected==='events'){
            const result=await api('events/search','POST',eventQuery);
            next.events=result.items;cursor=result.next_cursor;
        }
        if(!current())return;
        Object.assign(data,next);collectionCursors=cursors;
        if(selected==='events')eventCursor=cursor;
        render();
    }catch(e){
        if(!current())return;
        $('content').innerHTML='<div class="empty" role="alert"></div>';
        $('content').firstChild.textContent=e.message;
    }
}
function render(){let html='';
if(page==='overview'){let counts=[['Активы',data.overview.counts.assets,'Зарегистрировано'],['Оповещения',data.overview.counts.alerts,'Срабатывания правил'],['Открытые кейсы',data.overview.counts.open_cases,'Требуют внимания'],['На согласовании',data.overview.counts.pending_responses,'Два независимых голоса']];html=`<div class="stats">${counts.map(([a,b,c])=>`<div class="stat"><p>${a}</p><div class="number">${b}</div><small>${c}</small></div>`).join('')}</div><div class="split">${panel('Последние оповещения',alertTable(data.overview.recent_alerts))}${panel('Границы текущей поставки','<div class="body-pad"><span class="dot"></span> Локальный контур<div class="progress"><span></span></div><p>Транзакционный приём → обнаружение → кейс → согласование.</p><p class="muted">SQLite или PostgreSQL · Local Lab / OIDC. Коллекторы и mTLS-шлюз работают в лабораторном режиме.</p><div class="callout">Согласованные заявки не отправляются на устройства.</div></div>')}</div>${panel('Начало работы','<div class="body-pad"><p>1. Добавьте актив. 2. Создайте правило и опубликуйте от reviewer-one. 3. Отправьте синтетические события. 4. Откройте кейс из оповещения.</p><p class="muted">Готовый сквозной сценарий: <code>python tools/demo.py</code></p></div>')}`;}
if(page==='findings'){const manage=['admin','lead'].includes(user.role)&&fullScope();html=`<div class="toolbar">${manage?button('+ Импорт JSON','import-findings'):''}<span class="muted">Приоритет: вес уровня × критичность актива. Импортированные сведения требуют проверки.</span></div>`+panel('Находки · по приоритету',table(['НАЗВАНИЕ / ID','КОМПОНЕНТ','УРОВЕНЬ','ПРИОРИТЕТ','СТАТУС','ОТВЕТСТВЕННЫЙ / СРОК','ДЕЙСТВИЯ'],data.findings.map(f=>[E(f.title)+'<br><small>'+E(f.vulnerability_id)+'</small>',E(f.component)+' '+E(f.component_version),badge(f.severity),E(f.priority_score)+'/100',badge(f.status),E(f.owner||'Не назначен')+'<br>'+E(f.due_date||'Без срока')+(f.overdue?' · Просрочено':''),button('Карточка','inspect-finding',f.id)+(['admin','lead','analyst'].includes(user.role)?button('Исправление','finding-workflow',f.id):'')])));}
if(page==='alerts')html=panel('Очередь оповещений',alertTable(data.alerts));
if(page==='assets')html=`<div class="toolbar">${button('+ Добавить актив','new-asset')}</div>`+panel('Каталог активов',table(['УЗЕЛ','UUID','ОС','ГРУППА','ЧУВСТВИТЕЛЬНОСТЬ','ВЛАДЕЛЕЦ','КРИТИЧНОСТЬ','СОСТОЯНИЕ','ПОСЛЕДНЕЕ НАБЛЮДЕНИЕ'],data.assets.map(a=>[E(a.hostname),E(a.id),E(a.os),E(a.group||'lab'),badge(a.sensitivity||'internal'),E(a.owner||'Не назначен'),E(a.criticality)+'/5',badge(a.presence),E(a.last_seen||'—')])));
if(page==='events')html=`<div class="toolbar">${button('+ Принять JSON batch','ingest')}${button('Фильтры','filter-events')}${button('Сбросить','reset-events')}<span class="muted">${E(Object.entries(eventQuery).map(([k,v])=>k+': '+v).join(' · ')||'Все доступные события')}</span></div>`+panel('События · порядок приёма',table(['#','ВРЕМЯ СОБЫТИЯ','ИСТОЧНИК','ТИП','ДЕЙСТВИЕ'],data.events.map(e=>[E(e.sequence),E(e.event_time),E(e.source_id),E(e.attributes.event_type||'—'),button('Данные','inspect-event',e.sequence)])))+(eventCursor!==null?button('Ещё события','more-events'):'');
if(page==='rules')html=`<div class="toolbar">${button('+ Создать правило','new-rule')}</div>`+panel('Версии правил',table(['НАЗВАНИЕ','УСЛОВИЕ','УРОВЕНЬ','СТАТУС','ДЕЙСТВИЯ'],data.rules.map(r=>[E(r.name),(r.conditions||[r]).map(c=>`${E(c.field)} ${E(c.operator)} ${E(c.value)}`).join(r.match==='any'?' ИЛИ ':' И '),badge(r.severity),badge(r.status),button('Проверить','test-rule',r.id)+button('Replay','replay',r.id)+(r.status==='draft'?button('Опубликовать','publish',r.id):'')])));
if(page==='cases')html=panel('Расследования',table(['НАЗВАНИЕ','ОТВЕТСТВЕННЫЙ','СТАТУС','ВЕРСИЯ','ДЕЙСТВИЯ'],data.cases.map(c=>[E(c.title),E(c.owner),badge(c.status),E(c.version),button('Карточка','inspect-case',c.id)+button('Статус','transition',c.id)+button('Доказательство','evidence',c.id)+button('Заявка','response',c.id)])));
if(page==='responses')html='<div class="callout">Только согласование. APPROVED не означает, что действие выполнено на узле.</div><br>'+panel('Заявки',table(['ДЕЙСТВИЕ','ИНИЦИАТОР','ГОЛОСА','СТАТУС','ДЕЙСТВИЯ'],data.responses.map(j=>{const active=['PENDING_APPROVAL','APPROVED'].includes(j.status)&&j.expires_at>Date.now()/1000;const lead=['admin','lead'].includes(user.role);return [E(j.action),E(j.created_by),`${j.approvals.length}/2`,badge(!active&&['PENDING_APPROVAL','APPROVED'].includes(j.status)?'EXPIRED':j.status),button('Карточка','inspect-response',j.id)+(active&&j.status==='PENDING_APPROVAL'&&lead&&j.created_by!==user.subject?button('Согласовать','approve',j.id)+button('Отказать','reject-response',j.id):'')+(active&&(lead||j.created_by===user.subject)?button('Отменить','cancel-response',j.id):'')]})));
if(page==='audit')html=`<div class="toolbar">${button('Экспорт evidence bundle','export')}</div>`+panel('Журнал текущего тенанта',table(['ВРЕМЯ','СУБЪЕКТ','ДЕЙСТВИЕ','РЕСУРС','HASH'],data.audit.slice().reverse().map(a=>[E(a.body.time),E(a.body.actor),E(a.body.action),E(a.body.resource),E(a.hash.slice(0,14))+'…'])));
if(page==='identities')html=`<div class="toolbar">${button(user.auth_method==='oidc'?'+ Collector key':'+ Учётная запись','new-identity')}</div>`+panel('Доступ к тенанту',table(['СУБЪЕКТ','РОЛЬ','ГРУППЫ / УРОВЕНЬ','СТАТУС','ДЕЙСТВУЕТ ДО','ДЕЙСТВИЯ'],data.identities.map(i=>[E(i.subject)+(i.auth_method==='oidc'?' · SSO':''),E(i.role),E(i.policy.groups.join(', '))+' / '+E(i.policy.max_sensitivity)+(i.policy.assigned_only?' · свои кейсы':''),badge(i.status),E(new Date(i.expires*1000).toLocaleString('ru-RU')),(i.auth_method==='oidc'||(user.auth_method==='oidc'&&i.role!=='collector')?'':button('Политика','identity-policy',i.id)+button('Новый ключ','identity-rotate',i.id))+(i.revoked?'':button('Отозвать','identity-revoke',i.id))])));
if(page==='sessions')html=panel('Активные сеансы',table(['СУБЪЕКТ','РОЛЬ','СОЗДАН','ПОСЛЕДНИЙ ЗАПРОС','ИСТЕКАЕТ','ДЕЙСТВИЕ'],data.sessions.map(x=>[E(x.subject)+(x.auth_method==='oidc'?' · SSO / '+E(x.acr):''),E(x.role),E(new Date(x.created_at*1000).toLocaleString('ru-RU')),E(new Date(x.last_seen*1000).toLocaleString('ru-RU')),E(new Date(x.expires*1000).toLocaleString('ru-RU')),button('Завершить','end-session',x.id)])));
if(page==='telemetry'){
 const t=data.telemetry,canWrite=user.role==='admin'&&fullScope();
 const names={pending:'Ожидают обработки',retry:'Повторная попытка',dead:'В очереди ошибок',done:'Обработано'};
 html=`<div class="toolbar">${canWrite?button('+ Источник','new-source')+button('Квоты приёма','edit-quotas'):''}<span class="muted">${E({ok:'Очередь обработана',backlog:'Есть необработанные события',degraded:'Требуется внимание'}[t.health.status])} · ${E(t.health.profile)} / один узел</span></div>`;
 html+=`<div class="stats">${Object.entries(names).map(([key,name])=>`<div class="stat"><p>${name}</p><div class="number">${E(t.health.counts[key])}</div><small>${key==='dead'?'После 3 неудачных попыток':key==='done'?'Устойчиво зафиксировано':'Сохранено в БД'}</small></div>`).join('')}</div>`;
 html+=panel('Источники событий',table(['ИСТОЧНИК','SOURCE ID','АКТИВЫ','ПРИНЯТО / ПОВТОРЫ','ПОСЛЕДНИЙ ПРИЁМ','СОСТОЯНИЕ','ДЕЙСТВИЕ'],t.sources.map(x=>[E(x.name),E(x.source_id),E(x.asset_ids.length),`${x.accepted_count} / ${x.duplicate_count}`,E(x.last_seen?new Date(x.last_seen).toLocaleString('ru-RU'):'—'),badge(x.enabled?'Приём включён':'Приостановлен'),canWrite?button(x.enabled?'Приостановить':'Возобновить','source-state',x.id):'—'])));
 html+=panel('Ошибки обработки',table(['SEQUENCE','SOURCE ID','ПРИЧИНА','ПОПЫТКИ','ДЕЙСТВИЕ'],t.dead.items.map(x=>[E(x.seq),E(x.source_id),E(x.error_code),E(x.attempts),canWrite?button('Повторить','retry-dead',x.seq):'—']),'Ошибок обработки нет'));
 if(collectionCursors.sources!==null)html+=button('Ещё источники','more-collection','sources');
 if(t.dead.next_cursor!==null)html+=button('Ещё ошибки','more-dead');
 html+=panel('Доставка outbox',`<div class="body-pad"><p>${t.outbox.bound?'Брокер привязан':'Брокер не привязан — записи сохранены в БД'} · максимум ${E(t.outbox.max_attempts)} попыток</p></div>`+table(['ПОТОК','ОЖИДАЮТ','LEASE','RETRY','DLQ','ДОСТАВЛЕНО'],Object.entries(t.outbox.counts).map(([stream,c])=>[E(stream),E(c.pending),E(c.leased),E(c.retry),E(c.dead),E(c.done)]))+table(['ПОТОК','SEQUENCE','ПРИЧИНА','ПОПЫТКИ','РЕВИЗИЯ'],t.outbox.dead_letters.map(x=>[E(x.stream),E(x.seq),E(x.error_code),E(x.attempts),E(x.revision)]),'Нет ошибок доставки'));
 html+=panel('Лимиты и состояние',`<div class="body-pad"><p>Событий в минуту: <strong>${E(t.health.quotas.max_events_per_minute)}</strong> · входных байтов в сутки: <strong>${E(t.health.quotas.max_bytes_per_day)}</strong> · очередь: <strong>${E(t.health.quotas.max_pending)}</strong></p><p class="muted">Хранение: ${E(t.health.stored_events)} / ${E(t.health.capacity.max_stored_events)} событий · ${t.health.capacity.status==='full'?'лимит исчерпан — новый приём приостановлен':'есть резерв'}</p><p class="muted">Возраст старейшего ожидающего события: ${t.health.oldest_pending_seconds===null?'—':E(t.health.oldest_pending_seconds)+' с'} · последняя успешная обработка: ${t.health.worker?.last_success?E(new Date(t.health.worker.last_success*1000).toLocaleString('ru-RU')):'—'}</p><p class="muted">При переполнении batch отклоняется целиком. Повтор не расходует квоту новых событий, но учитывается в отдельном бюджете запросов. История не удаляется автоматически. mTLS gateway и отдельный SQLite journal broker доступны через CLI; распределённый broker не включён.</p></div>`);
}
if(!['overview','events','telemetry'].includes(page)&&collectionCursors[page]!==null&&collectionCursors[page]!==undefined)html+=button('Ещё записи','more-collection',page);
$('content').innerHTML=html;}
function alertTable(alerts){return table(['ОПОВЕЩЕНИЕ','УРОВЕНЬ','ПРАВИЛО','ДЕЙСТВИЕ'],alerts.map(a=>[E(a.title),badge(a.severity),'v'+E(a.rule_version),button('Объяснение','inspect-alert',a.id)+button('Создать кейс','new-case',a.id)]));}
function modal(title,fields,onSubmit){$('modal-title').textContent=title;$('fields').innerHTML=fields;$('form-error').textContent='';$('submit-modal').hidden=!onSubmit;submit=onSubmit;$('modal').showModal();}
function input(name,label,value='',type='text'){return `<label for="f-${name}">${E(label)}</label><input id="f-${name}" name="${E(name)}" value="${E(value)}" type="${type}" required>`;}
function select(name,label,values){return `<label for="f-${name}">${E(label)}</label><select id="f-${name}" name="${E(name)}">${values.map(v=>`<option>${E(v)}</option>`).join('')}</select>`;}
function area(name,label,value=''){return `<label for="f-${name}">${E(label)}</label><textarea id="f-${name}" name="${E(name)}" required>${E(value)}</textarea>`;}
function policyFields(policy={groups:['lab'],max_sensitivity:'internal',assigned_only:false}){return input('groups','Разрешённые группы через запятую (* — все)',policy.groups.join(', '))+select('max_sensitivity','Максимальная чувствительность',[policy.max_sensitivity,...['public','internal','confidential','restricted'].filter(x=>x!==policy.max_sensitivity)])+select('assigned_only','Только назначенные себе кейсы',policy.assigned_only?['Да','Нет']:['Нет','Да']);}
function policyValue(v){return {groups:v.groups.split(',').map(x=>x.trim()).filter(Boolean),max_sensitivity:v.max_sensitivity,assigned_only:v.assigned_only==='Да'};}
function showKey(result){modal('Сохраните новый ключ',`<p>Ключ показывается только сейчас. Сохраните его до закрытия окна.</p><label for="issued-key">${E(result.subject)} · ${E(result.role)}</label><textarea id="issued-key" readonly>${E(result.token)}</textarea><p class="muted">Старый ключ и прежние сеансы при ротации уже недействительны.</p>`,null);}
function inspect(title,obj){modal(title,`<pre>${E(JSON.stringify(obj,null,2))}</pre>`,null);}
async function action(a,id){const revision=loadRevision,principal=user;const current=()=>revision===loadRevision&&principal===user;try{
if(a==='inspect-finding')inspect('Находка и история',data.findings.find(x=>x.id===id));
if(a==='import-findings'){const assets=(await allItems('assets')).items;if(!current())return;if(!assets.length)throw Error('Сначала создайте актив');const sample={source:'manual-scanner',observed_at:new Date().toISOString(),findings:[{external_id:'scan-'+crypto.randomUUID().slice(0,8),asset_id:assets[0].id,title:'Проверка компонента',component:'demo-package',component_version:'1.0',vulnerability_id:'LAB-001',severity:'high'}]};modal('Импорт результатов сканирования',area('document','Локальный JSON: до 100 находок',JSON.stringify(sample,null,2))+'<p class="muted">Повтор того же наблюдения не меняет историю. Для нового сканирования нужен новый external_id.</p>',v=>api('posture/imports','POST',JSON.parse(v.document)));}
if(a==='finding-workflow'){const f=data.findings.find(x=>x.id===id);const statuses=['open','investigating','remediation_planned','mitigated',...(['admin','lead'].includes(user.role)&&fullScope()?['accepted','fixed','false_positive']:[])];modal('План исправления',select('status','Состояние',[...new Set([...(statuses.includes(f.status)?[f.status]:[]),...statuses])])+input('owner','Ответственный (субъект)',f.owner||user.subject)+input('due_date','Срок',f.due_date||'','date').replace(' required','')+area('reason','Причина изменения')+input('evidence_id','UUID доказательства для fixed',f.evidence_id||'').replace(' required',''),v=>api(`posture/findings/${id}/workflow`,'POST',{status:v.status,owner:v.owner,due_date:v.due_date||null,reason:v.reason,...(v.evidence_id?{evidence_id:v.evidence_id}:{})},{'If-Match':String(f.version)}));}
if(a==='new-source'){
 const [identities,assets]=await Promise.all([allItems('identities'),allItems('assets')]);
 if(!current())return;
 const collectors=identities.items.filter(x=>x.role==='collector'&&x.status==='active');
 if(!collectors.length){notice('Сначала создайте действующую учётную запись с ролью collector.');return;}
 const choices='<label for="f-collector_id">Collector</label><select id="f-collector_id" name="collector_id">'+collectors.map(x=>`<option value="${E(x.id)}">${E(x.subject)}</option>`).join('')+'</select>';
 const checks='<fieldset class="asset-choices"><legend>Разрешённые активы (до 100)</legend>'+assets.items.map(x=>`<label><input type="checkbox" name="asset" value="${E(x.id)}"> ${E(x.hostname)} <small>${E(x.group||'lab')}</small></label>`).join('')+'</fieldset>';
 modal('Регистрация источника',input('name','Название')+input('source_id','Source ID','source-'+crypto.randomUUID().slice(0,8))+choices+checks,v=>api('telemetry/sources','POST',{name:v.name,source_id:v.source_id,collector_id:v.collector_id,asset_ids:Array.from(document.querySelectorAll('[name="asset"]:checked')).map(x=>x.value)}));
}
if(a==='source-state'){const source=data.telemetry.sources.find(x=>x.id===id);modal(source.enabled?'Приостановить приём':'Возобновить приём',area('reason','Причина'),v=>api(`telemetry/sources/${id}/state`,'POST',{enabled:!source.enabled,reason:v.reason},{'If-Match':String(source.version)}));}
if(a==='edit-quotas'){const q=data.telemetry.health.quotas;modal('Квоты текущего тенанта',input('max_events_per_minute','Событий в минуту',q.max_events_per_minute,'number')+input('max_bytes_per_day','Входных байтов в сутки',q.max_bytes_per_day,'number')+input('max_pending','Максимум ожидающих событий',q.max_pending,'number'),v=>api('telemetry/quotas','POST',Object.fromEntries(Object.entries(v).map(([k,n])=>[k,Number(n)])),{'If-Match':String(q.version)}));}
if(a==='retry-dead'){const dead=data.telemetry.dead.items.find(x=>String(x.seq)===id);modal('Повторить обработку #'+id,area('reason','Что исправлено')+'<p class="muted">Исходное событие сохраняется. Повтор не создаёт дубликат уже зафиксированного алерта.</p>',v=>api(`telemetry/dead-letters/${id}/retry`,'POST',v,{'If-Match':String(dead.work_revision)}));}
if(a==='more-dead'){const cursor=data.telemetry.dead.next_cursor;const extra=await api('telemetry/dead-letters?after='+cursor);if(!current()||data.telemetry.dead.next_cursor!==cursor)return;data.telemetry.dead.items.push(...extra.items);data.telemetry.dead.next_cursor=extra.next_cursor;render();}

if(a==='new-identity')modal('Создать учётную запись',input('subject','Уникальный субъект')+select('role','Роль',user.auth_method==='oidc'?['collector']:['analyst','lead','auditor','collector','admin'])+input('ttl_seconds','Срок ключа в секундах (60–86400)','3600','number')+policyFields(),v=>api('identities','POST',{subject:v.subject,role:v.role,ttl_seconds:Number(v.ttl_seconds),policy:policyValue(v)}));
if(a==='identity-policy'){const obj=data.identities.find(x=>x.id===id);modal('Политика: '+obj.subject,policyFields(obj.policy)+'<p class="muted">Сохранение завершит все сеансы этой учётной записи.</p>',v=>api(`identities/${id}/policy`,'POST',{policy:policyValue(v)},{'If-Match':String(obj.version)}));}
if(a==='identity-rotate'){const obj=data.identities.find(x=>x.id===id);modal('Ротация ключа: '+obj.subject,input('ttl_seconds','Срок нового ключа (секунды)','3600','number')+'<p>Старый ключ и все сеансы будут отозваны сразу.</p>',v=>api(`identities/${id}/rotate`,'POST',{ttl_seconds:Number(v.ttl_seconds)},{'If-Match':String(obj.version)}));}
if(a==='identity-revoke'){const obj=data.identities.find(x=>x.id===id);modal('Отозвать доступ: '+obj.subject,area('reason','Причина'),v=>api(`identities/${id}/revoke`,'POST',v,{'If-Match':String(obj.version)}));}
if(a==='end-session')modal('Завершить сеанс','<p>Следующий запрос из этого сеанса потребует повторного входа.</p>',()=>api(`sessions/${id}/revoke`,'POST',{}));
if(a==='new-asset')modal('Добавить актив',input('hostname','Имя узла')+input('os','Операционная система','Linux')+input('owner','Владелец',user.subject)+input('group','Группа','lab')+select('sensitivity','Чувствительность',['internal','public','confidential','restricted'])+input('heartbeat_interval_seconds','Интервал heartbeat, сек.',60,'number'),v=>api('assets','POST',{...v,heartbeat_interval_seconds:Number(v.heartbeat_interval_seconds)}));
if(a==='new-rule')modal('Черновик правила',input('name','Название')+select('field','Поле',['event_type','outcome','process_name','severity'])+select('operator','Оператор',['eq','contains','gte'])+input('value','Значение')+select('match','Объединение',['all','any'])+select('field2','Второе условие',['Не использовать','event_type','outcome','process_name','severity'])+select('operator2','Второй оператор',['eq','contains','gte'])+input('value2','Второе значение').replace(' required','')+select('severity','Уровень',['medium','high','critical','low']),v=>{const conditions=[{field:v.field,operator:v.operator,value:v.operator==='gte'?Number(v.value):v.value}];if(v.field2!=='Не использовать')conditions.push({field:v.field2,operator:v.operator2,value:v.operator2==='gte'?Number(v.value2):v.value2});return api('rules','POST',{name:v.name,severity:v.severity,match:v.match,conditions});});
if(a==='test-rule')modal('Проверка правила без алертов',area('fixtures','Примеры: attributes и expected (до 100)',JSON.stringify([{attributes:{event_type:'authentication',outcome:'failure'},expected:true},{attributes:{outcome:'success'},expected:false}],null,2)),v=>api(`rules/${id}/test`,'POST',{fixtures:JSON.parse(v.fixtures)}));
if(a==='publish'){let r=data.rules.find(x=>x.id===id);await api(`rules/${id}/publish`,'POST',{}, {'If-Match':String(r.version)});await load();}
if(a==='replay'){const result=await api(`rules/${id}/replay`,'POST',{});if(current())inspect('Replay без создания алертов',result);}
if(a==='new-case')modal('Новое расследование',input('title','Название')+input('owner','Ответственный',user.subject),v=>api('cases','POST',{...v,alert_id:id},{'Idempotency-Key':crypto.randomUUID()}));
if(a==='transition'){let c=data.cases.find(x=>x.id===id), states={NEW:['TRIAGE','CLOSED'],TRIAGE:['INVESTIGATING','CLOSED'],INVESTIGATING:['CONTAINED','RECOVERING','RESOLVED'],CONTAINED:['RECOVERING','INVESTIGATING'],RECOVERING:['RESOLVED','INVESTIGATING'],RESOLVED:['CLOSED','INVESTIGATING'],CLOSED:['INVESTIGATING']};modal('Изменить статус',select('status','Следующий статус',states[c.status])+area('reason','Причина'),v=>api(`cases/${id}/status`,'PATCH',v,{'If-Match':String(c.version)}));}
if(a==='evidence')modal('Приобщить текстовое доказательство',input('name','Название')+area('content','Текст артефакта'),v=>api('evidence','POST',{...v,case_id:id}));
if(a==='response'){let c=data.cases.find(x=>x.id===id),alerts=(await allItems('alerts')).items,asset=alerts.find(x=>x.id===c.alert_id)?.asset_id;if(!current())return;modal('Заявка на согласование',select('action','Действие',['collect_metadata','isolate_host','release_isolation'])+area('reason','Обоснование')+'<p class="muted">Выполнение отключено. Требуются два согласующих, кроме инициатора. TTL 5 минут.</p>',v=>api('responses','POST',{...v,asset_id:asset,case_id:id}));}
if(a==='reject-response'||a==='cancel-response'){const obj=data.responses.find(x=>x.id===id),op=a==='reject-response'?'reject':'cancel';modal(op==='reject'?'Отказать в согласовании':'Отменить заявку',area('reason','Причина'),v=>api(`responses/${id}/${op}`,'POST',v,{'If-Match':String(obj.version)}));}
if(a==='approve'){let j=data.responses.find(x=>x.id===id);await api(`responses/${id}/approvals`,'POST',{}, {'If-Match':String(j.version)});await load();}
if(a==='ingest')modal('Приём событий',area('json','JSON batch',JSON.stringify({events:[{event_id:'example-1',source_id:'lab-source',asset_id:'ID из каталога активов',event_time:new Date().toISOString(),schema_version:1,attributes:{event_type:'authentication',outcome:'failure'}}]},null,2)),v=>api('events/ingest','POST',JSON.parse(v.json)));
if(a==='filter-events')modal('Фильтры событий',Object.entries({event_type:'Тип события',source_id:'Источник',asset_id:'UUID актива',outcome:'Исход',time_from:'Время от, ISO 8601 с часовым поясом',time_to:'Время до (не включительно)'}).map(([k,v])=>input(k,v,eventQuery[k]||'').replace(' required','')).join(''),async v=>{const query=Object.fromEntries(Object.entries(v).filter(([k,x])=>x.trim()));await api('events/search','POST',query);eventQuery=query;});
if(a==='reset-events'){eventQuery={};await load();}
if(a==='more-collection'){const cursor=collectionCursors[id];if(cursor===null||cursor===undefined)return;const result=await api(collectionPath(id)+'?after='+encodeURIComponent(cursor));if(!current()||collectionCursors[id]!==cursor)return;const items=id==='sources'?data.telemetry.sources:data[id];items.push(...result.items);collectionCursors[id]=result.next_cursor;render();}
if(a==='more-events'){const cursor=eventCursor;const result=await api('events/search','POST',{...eventQuery,after:cursor});if(!current()||eventCursor!==cursor)return;data.events.push(...result.items);eventCursor=result.next_cursor;render();}
if(['inspect-event','inspect-alert','inspect-case','inspect-response'].includes(a)){let kind={'inspect-event':'events','inspect-alert':'alerts','inspect-case':'cases','inspect-response':'responses'}[a];inspect('Карточка объекта',data[kind].find(x=>String(kind==='events'?x.sequence:x.id)===id));}
if(a==='export'){let bundle=await api('evidence/export');let url=URL.createObjectURL(new Blob([JSON.stringify(bundle,null,2)],{type:'application/json'}));let link=document.createElement('a');link.href=url;link.download='bastion-evidence.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);notice('Экспорт сохранён. Проверка: python -m bastion verify bastion-evidence.json');}
}catch(e){if(current())notice(e.message);}}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();const button=$('lab-login');if(oidcEnabled||button.disabled)return;const revision=++loginRevision;button.disabled=true;try{const result=await api('session','POST',{token:$('token').value});if(revision!==loginRevision)return;user=result;$('token').value='';$('login-error').textContent='';data={};page='overview';eventQuery={};eventCursor=null;await enter();}catch(err){$('login-error').textContent=err.message;}finally{button.disabled=false;}});
$('nav').addEventListener('click',e=>{let b=e.target.closest('[data-page]');if(b){page=b.dataset.page;load();}});
$('content').addEventListener('click',e=>{let b=e.target.closest('[data-action]');if(b)action(b.dataset.action,b.dataset.id);});
$('refresh').addEventListener('click',load);
$('logout').addEventListener('click',async()=>{try{await api('logout','POST',{});leave();}catch(e){notice(e.message);}});
$('close-modal').addEventListener('click',()=>$('modal').close());
$('modal').addEventListener('close',()=>{if(!$('modal').open){const hadKey=!!$('issued-key');$('fields').replaceChildren();submit=null;if(hadKey)load();}});
$('modal-form').addEventListener('submit',async e=>{e.preventDefault();if(!submit)return;$('submit-modal').disabled=true;try{const result=await submit(Object.fromEntries(new FormData(e.target)));if(result?.token){showKey(result);data.identities=[];return;}if(result?.results&&result.dry_run){$('modal').close();modal(`Проверка: ${result.passed} из ${result.total}`,table(['ПРИМЕР','ОЖИДАНИЕ','РЕЗУЛЬТАТ','ПРОВЕРКА'],result.results.map(r=>[E(r.index+1),E(r.expected),E(r.matched),r.passed?'Пройдено':'Не совпало'])),null);return;}$('modal').close();await load();}catch(err){$('form-error').textContent=err.message;}finally{$('submit-modal').disabled=false;}});
async function startOIDC(button,reauth=false){
    if(button.disabled)return;
    button.disabled=true;
    try{const result=await api('oidc/start','POST',reauth?{reauth:true}:{});window.location.assign(result.authorization_url);}
    catch(err){if(user)notice(err.message);else $('login-error').textContent=err.message;button.disabled=false;}
}
$('oidc-login').addEventListener('click',()=>startOIDC($('oidc-login')));
$('reauth').addEventListener('click',()=>startOIDC($('reauth'),true));
(async()=>{
    try{
        const config=await api('oidc/config');
        oidcEnabled=config.enabled===true;
        if(oidcEnabled){
            $('lab-label').hidden=true;$('token').hidden=true;$('token').required=false;
            $('lab-login').hidden=true;$('oidc-login').hidden=false;
            $('login-hint').textContent='Вход через настроенного провайдера SSO. Требуется подтверждённый уровень MFA.';
        }
    }catch(err){$('login-error').textContent='Не удалось получить настройки входа';}
    if(oidcFailure){
        $('login-error').textContent='Вход через SSO не подтверждён. Начните новый вход.';
        history.replaceState(null,'','/');
    }
})();
(async()=>{const revision=loginRevision;try{const result=await api('session');if(revision===loginRevision){user=result;await enter();if(oidcFailure)notice('Повторный вход через SSO не подтверждён. Высокорисковые действия остаются заблокированы.');}}catch{}})();
