"""Optional browser verification: requires playwright and Chromium, not runtime dependencies."""
import json
import argparse
import subprocess
import sys
import os
import threading
import tempfile
from datetime import UTC, datetime, timedelta
from contextlib import nullcontext
from unittest.mock import patch
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
from bastion.core import Store
from bastion.server import Server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seed', action='store_true')
    parser.add_argument('--output', default='var/ui-check')
    args = parser.parse_args()
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    (output/'result.json').unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix='bastion-ui-') if args.seed else nullcontext('var') as directory:
        verify_ui(args, Path(directory), output)


def verify_ui(args, directory, output):
    database = directory/'bastion.sqlite3'
    if args.seed:
        subprocess.run([sys.executable, '-m', 'bastion', '--db', str(database), 'init'], check=True)
    credentials_path = next(directory.glob('lab-credentials-*.json'))
    credentials = json.loads(credentials_path.read_text(encoding='utf-8'))
    with Server(('127.0.0.1', 0), Store(database)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            if args.seed:
                subprocess.run([sys.executable, 'tools/demo.py', '--url',
                                f'http://127.0.0.1:{server.server_port}', '--credentials',str(credentials_path),
                                '--output',str(directory/'demo-evidence.json')], check=True)
            # Safe processor fault fixture: no failure injection endpoint exists in the product API.
            principal = server.store.authenticate(credentials['operator']['token'])
            # JSON.parse/stringify in a browser can silently round int64 and
            # convert 1.0 to 1, invalidating a canonical audit hash.
            with server.store.tx() as db:
                server.store.audit(db, principal, 'test.export_numeric_fixture', 'synthetic',
                                   {'float': 1.0, 'int64': 9007199254740993})
            asset = server.store.list(principal, 'assets')[0]
            original = server.store.detect_event
            def controlled_failure(db, row):
                if row['event_id']=='ui-dead':
                    raise ValueError('controlled UI fixture')
                return original(db, row)
            with patch.object(server.store, 'detect_event', side_effect=controlled_failure):
                server.store.ingest(principal, {'events': [{'event_id':'ui-dead', 'source_id':'ui-fault-fixture',
                    'asset_id':asset['id'], 'event_time':'2026-11-14T07:00:00Z', 'schema_version':1,
                    'attributes':{'event_type':'diagnostic'}}]})
                for _ in range(3):
                    server.store.process()
                    with server.store.tx() as db:
                        db.execute("UPDATE events SET next_attempt=0 WHERE event_id='ui-dead'")
            with sync_playwright() as pw:
                options = {'headless': True}
                if os.environ.get('CHROMIUM_EXECUTABLE'):
                    options['executable_path'] = os.environ['CHROMIUM_EXECUTABLE']
                browser = pw.chromium.launch(**options)
                page = browser.new_page(viewport={'width': 1440, 'height': 1000})
                errors = []
                def monitor(target):
                    target.on('pageerror', lambda e: errors.append('pageerror: '+str(e)))
                    # Chromium logs the expected anonymous GET /session 401.
                    target.on('console', lambda m: errors.append('console: '+m.text)
                              if m.type=='error' and not (
                                  '401 (Unauthorized)' in m.text and m.location.get('url','').endswith('/api/v1/session')
                              ) else None)
                    target.on('requestfailed', lambda r: errors.append('request failed: '+r.url)
                              if r.failure!='net::ERR_ABORTED' else None)
                monitor(page)
                page.goto(f'http://127.0.0.1:{server.server_port}')
                page.locator('#token').fill(credentials['operator']['token'])
                page.locator('#lab-login').click()
                page.locator('.stats').wait_for()
                assert page.locator('.number').count() == 4
                page.screenshot(path=str(output/'overview.png'), full_page=True)
                sections = {
                    'overview':'Последние оповещения', 'alerts':'Очередь оповещений',
                    'assets':'Каталог активов', 'events':'События · порядок приёма',
                    'rules':'Версии правил', 'cases':'Расследования', 'responses':'Заявки',
                    'audit':'Журнал текущего тенанта', 'identities':'Доступ к тенанту',
                    'sessions':'Активные сеансы', 'telemetry':None, 'findings':'Находки · по приоритету',
                }
                assert page.locator('#nav [data-page]').count() == len(sections)
                for key, heading in sections.items():
                    page.locator(f'[data-page="{key}"]').click()
                    if heading:
                        page.locator('#content').get_by_role('heading', name=heading, exact=True).wait_for()
                    else:
                        page.locator('#content [data-action="edit-quotas"]').wait_for()
                    assert page.locator(f'[data-page="{key}"]').evaluate("el => el.classList.contains('active')")
                    assert not page.locator('#content [role="alert"]').count()
                    assert page.locator('#notice').is_hidden()
                    page.screenshot(path=str(output/f'section-{key}.png'),full_page=True)
                page.locator('[data-page="audit"]').click()
                page.get_by_text('Исходный экспорт не подписан.', exact=False).wait_for()
                with page.expect_download() as downloaded:
                    page.locator('[data-action="export"]').click()
                exported = directory/'browser-evidence.json'
                downloaded.value.save_as(str(exported))
                from bastion.evidence_vault import inspect_bundle
                checked = inspect_bundle(exported, principal['tenant'])
                assert checked['valid'] and checked['trust']=='unanchored-source' and checked['evidence_count']>=1
                rows = json.loads(exported.read_text(encoding='utf-8'))['audit']
                details = next(r['body']['details'] for r in rows if r['body']['action']=='test.export_numeric_fixture')
                assert type(details['float']) is float and details['int64']==9007199254740993
                expect(page.locator('#notice')).to_contain_text('Неподписанный экспорт')
                # Hold an earlier navigation response until a newer page has rendered.
                held = []
                page.route('**/api/v1/alerts',lambda route: held.append(route))
                page.locator('[data-page="alerts"]').click()
                page.wait_for_function("document.querySelector('#content').textContent.includes('Загрузка')")
                page.locator('[data-page="assets"]').click()
                page.get_by_role('heading',name='Каталог активов',exact=True).wait_for()
                assert len(held)==1
                with page.expect_response(lambda r:r.url.endswith('/api/v1/alerts')) as late:
                    held[0].fulfill(response=held[0].fetch())
                late.value.finished()
                page.evaluate("new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))")
                page.unroute('**/api/v1/alerts')
                assert page.get_by_role('heading',name='Каталог активов',exact=True).is_visible()
                assert page.locator('#content [role="alert"]').count()==0
                page.locator('[data-page="findings"]').click()
                page.locator('[data-action="import-findings"]').click()
                document=page.locator('#f-document').input_value()
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_role('cell',name='demo-package 1.0',exact=True).wait_for()
                page.locator('[data-action="import-findings"]').click()
                page.locator('#f-document').fill(document)
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                expect(page.locator('#content tbody tr')).to_have_count(1)
                page.locator('[data-action="finding-workflow"]').click()
                page.locator('#f-status').select_option('remediation_planned')
                page.locator('#f-owner').fill('analyst')
                page.locator('#f-due_date').fill((datetime.now(UTC).date()+timedelta(days=7)).isoformat())
                page.locator('#f-reason').fill('Плановое обновление компонента')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.locator('#content tbody').get_by_text('remediation_planned',exact=True).wait_for()
                page.locator('#refresh').click()
                page.locator('#content tbody').get_by_text('remediation_planned',exact=True).wait_for()
                assert page.locator('#content tbody').get_by_text('analyst',exact=False).count()==1
                page.screenshot(path=str(output/'posture.png'),full_page=True)
                page.locator('[data-action="inspect-finding"]').click()
                assert 'manual-import-unverified' in page.locator('#fields pre').inner_text()
                assert page.locator('#notice').is_hidden()
                page.locator('#close-modal').click()
                for action in ('sbom-cmdb','sbom-feed','sbom-import'):
                    page.locator(f'[data-action="{action}"]').click()
                    page.locator('#submit-modal').click()
                    page.locator('#modal').wait_for(state='hidden')
                    page.locator('[data-action="sbom-import"]').wait_for()
                sbom_row=page.locator('#content tbody tr').filter(has_text='pkg:pypi/bastion-demo')
                expect(sbom_row).to_have_count(1)
                expect(sbom_row).to_contain_text('observed')
                sbom_row.locator('[data-action="sbom-scan"]').click()
                expect(page.locator('#fields pre')).to_contain_text('document_sha256')
                page.locator('#close-modal').click()
                page.locator('[data-action="sbom-history"]').click()
                page.locator('#fields [data-action="sbom-scan"]').click()
                expect(page.locator('#fields pre')).to_contain_text('scanner-import-unverified')
                page.locator('#close-modal').click()
                page.locator('[data-action="sbom-import"]').click()
                doc=json.loads(page.locator('#f-document').input_value())
                doc['document']['components'][0].update(version='2.0',purl='pkg:pypi/bastion-demo@2.0')
                doc['observed_at']=(datetime.now(UTC)+timedelta(seconds=1)).isoformat()
                page.locator('#f-document').fill(json.dumps(doc))
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                expect(sbom_row).to_contain_text('fixed_candidate')
                page.screenshot(path=str(output/'sbom.png'),full_page=True)
                page.locator('[data-page="telemetry"]').click()
                page.locator('[data-action="retry-dead"]').wait_for()
                page.get_by_role('heading',name='Доставка outbox',exact=True).wait_for()
                expect(page.get_by_text('Хранение:',exact=False)).to_contain_text('байт')
                page.get_by_text('Брокер не привязан — записи сохранены в БД',exact=False).wait_for()
                page.screenshot(path=str(output/'telemetry.png'), full_page=True)
                page.locator('[data-action="retry-dead"]').click()
                page.locator('#f-reason').fill('Controlled fixture removed')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                server.store.process()
                page.locator('#refresh').click()
                page.get_by_text('Ошибок обработки нет', exact=True).wait_for()
                page.locator('[data-action="source-state"]').first.click()
                page.locator('#f-reason').fill('Maintenance test')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_text('Приостановлен', exact=True).wait_for()
                page.locator('[data-action="source-state"]').first.click()
                page.locator('#f-reason').fill('Maintenance completed')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_text('Приём включён', exact=True).wait_for()
                page.locator('[data-action="edit-quotas"]').click()
                page.locator('#f-max_events_per_minute').fill('20000')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_text('20000', exact=True).wait_for()
                page.locator('[data-action="new-source"]').click()
                page.locator('#f-name').fill('UI collector source')
                page.locator('[name="asset"]').first.check()
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_role('cell', name='UI collector source', exact=True).wait_for()
                analyst = server.store.authenticate(credentials['analyst']['token'])
                case = server.store.list(analyst, 'cases')[0]
                alert = next(a for a in server.store.list(analyst, 'alerts') if a['id']==case['alert_id'])
                pending = server.store.response(analyst, {'case_id':case['id'], 'asset_id':alert['asset_id'],
                    'action':'collect_metadata', 'reason':'UI rejection fixture'})
                page.locator('[data-page="responses"]').click()
                page.locator('[data-action="reject-response"]').click()
                page.locator('#f-reason').fill('Недостаточно оснований')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_text('REJECTED',exact=True).wait_for()
                page.locator('[data-action="cancel-response"]').click()
                page.locator('#f-reason').fill('Согласованная заявка больше не нужна')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_text('CANCELLED',exact=True).wait_for()
                assert page.locator('[data-action="approve"]').count()==0
                page.screenshot(path=str(output/'response-lifecycle.png'), full_page=True)
                page.locator('[data-page="assets"]').click()
                page.locator('[data-action="new-asset"]').click()
                page.locator('#f-hostname').fill('<img src=x onerror=alert(1)>')
                page.locator('#f-os').fill('Synthetic OS')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_role('cell', name='<img src=x onerror=alert(1)>', exact=True).wait_for()
                assert page.locator('#content img').count() == 0
                # Exercise filters and cursor pagination through the real UI.
                server.store.ingest(principal, {'events': [{'event_id':f'page-{i}', 'source_id':'ui-pages',
                    'asset_id':asset['id'], 'event_time':'2026-11-14T08:00:00Z', 'schema_version':1,
                    'attributes':{'event_type':'ui-pagination'}} for i in range(55)]})
                page.locator('[data-page="events"]').click()
                page.locator('[data-action="filter-events"]').click()
                page.locator('#f-event_type').fill('ui-pagination')
                page.locator('#f-source_id').fill('ui-pages')
                page.locator('#f-time_from').fill('2026-11-14T08:00:00Z')
                page.locator('#f-time_to').fill('2026-11-14T08:01:00Z')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.locator('[data-action="more-events"]').wait_for()
                assert page.locator('#content tbody tr').count()==50
                page.locator('[data-action="more-events"]').click()
                page.locator('[data-action="more-events"]').wait_for(state='hidden')
                expect(page.locator('#content tbody tr')).to_have_count(55)
                page.screenshot(path=str(output/'search.png'), full_page=True)
                page.locator('[data-page="rules"]').click()
                page.locator('[data-action="new-rule"]').click()
                page.locator('#f-name').fill('UI composite')
                page.locator('#f-field').select_option('outcome')
                page.locator('#f-value').fill('failure')
                page.locator('#f-field2').select_option('severity')
                page.locator('#f-operator2').select_option('gte')
                page.locator('#f-value2').fill('4')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                row=page.get_by_role('row').filter(has=page.get_by_role('cell',name='UI composite',exact=True))
                row.get_by_role('button',name='Проверить',exact=True).click()
                page.locator('#f-fixtures').fill(json.dumps([
                    {'attributes':{'outcome':'failure','severity':4},'expected':True},
                    {'attributes':{'outcome':'success','severity':4},'expected':False}]))
                page.locator('#submit-modal').click()
                page.get_by_text('Проверка: 2 из 2',exact=True).wait_for()
                page.screenshot(path=str(output/'rule-lab.png'), full_page=True)
                page.locator('#close-modal').click()
                page.locator('[data-page="identities"]').click()
                page.locator('[data-action="new-identity"]').click()
                page.locator('#f-subject').fill('ui-reader')
                page.locator('#f-groups').fill('unrelated-group')
                page.locator('#submit-modal').click()
                page.locator('#issued-key').wait_for()
                reader_key = page.locator('#issued-key').input_value()
                assert len(reader_key) == 43
                page.locator('#close-modal').click()
                page.get_by_role('cell', name='ui-reader', exact=True).wait_for()
                assert page.locator('#issued-key').count() == 0
                page.screenshot(path=str(output/'access.png'), full_page=True)
                reader = browser.new_page()
                monitor(reader)
                reader.goto(f'http://127.0.0.1:{server.server_port}')
                reader.locator('#token').fill(reader_key)
                reader.locator('#lab-login').click()
                reader.locator('.stats').wait_for()
                assert reader.locator('.number').all_text_contents() == ['0','0','0','0']
                assert reader.locator('[data-page="identities"]').count() == 0
                reader.close()
                row = page.get_by_role('row').filter(has=page.get_by_role('cell', name='ui-reader', exact=True))
                row.locator('[data-action="identity-rotate"]').click()
                page.locator('#submit-modal').click()
                page.locator('#issued-key').wait_for()
                assert page.locator('#issued-key').input_value() != reader_key
                page.locator('#close-modal').click()
                row = page.get_by_role('row').filter(has=page.get_by_role('cell', name='ui-reader', exact=True))
                row.locator('[data-action="identity-revoke"]').click()
                page.locator('#f-reason').fill('UI smoke completed')
                page.locator('#submit-modal').click()
                page.locator('#modal').wait_for(state='hidden')
                page.get_by_role('cell', name='revoked', exact=True).wait_for()
                # Exercise collection pagination beyond the old 500-row ceiling.
                with server.store.tx() as db:
                    for i in range(501):
                        obj=server.store.base(principal,hostname=f'ui-page-{i}',os='Linux',
                                              owner='operator',group='pagination',sensitivity='internal',
                                              criticality=3,presence='unknown')
                        server.store.put(db,principal,'assets',obj,'asset.created')
                expected=len(server.store.list(principal,'assets'))
                page.locator('[data-page="assets"]').click()
                more=page.locator('[data-action="more-collection"][data-id="assets"]')
                more.wait_for()
                assert page.locator('#content tbody tr').count()==500
                more.click()
                more.wait_for(state='hidden')
                expect(page.locator('#content tbody tr')).to_have_count(expected)
                page.screenshot(path=str(output/'collection-pagination.png'),full_page=False)
                page.set_viewport_size({'width': 390, 'height': 844})
                page.locator('[data-page="overview"]').click()
                page.locator('.stats').wait_for()
                expect(page.locator('.number').first).to_have_text(str(expected))
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                page.screenshot(path=str(output/'mobile.png'), full_page=True)
                page.locator('#logout').click()
                page.locator('#login').wait_for(state='visible')
                assert not errors, errors
                (output/'result.json').write_text(json.dumps({'sections':list(sections),'javascript_errors':errors,'collection_pagination':True,'status':'passed'},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
                browser.close()
                print('UI: 12 sections, source binding/pause/resume, quotas, DLQ retry, filtered cursor, collection pagination, composite fixtures, response reject/cancel, posture import/dedup/plan, SBOM mapping/fixture/reconciliation/history, access, XSS, 390px — PASS')
        finally:
            server.shutdown()
            thread.join()


if __name__ == '__main__':
    main()
