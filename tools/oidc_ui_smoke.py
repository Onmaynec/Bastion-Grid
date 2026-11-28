"""Chromium SSO round-trip via the HTTPS QA provider; no external accounts."""
import json
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright
from bastion.core import Store
from bastion.server import Server
from tools.oidc_fixture import Provider, signed_bundle
from bastion.oidc import Federation, Transport


def main():
    output=Path('var/ui-check')
    output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='bastion-oidc-ui-') as directory:
        provider=Provider(directory)
        try:
            store=Store(Path(directory)/'db.sqlite')
            store.identity('alpha','lab-operator','admin')
            with Server(('127.0.0.1',0),store) as server:
                url=f'http://127.0.0.1:{server.server_port}'
                (document,digest),*_=signed_bundle(directory,provider.document())
                server.federation=Federation(store,document,digest,'fixture-secret',
                                             url+'/api/v1/oidc/callback',Transport(provider.context))
                thread=threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                try:
                    with sync_playwright() as pw:
                        browser=pw.chromium.launch()
                        # Browser trusts the synthetic fixture only. Server-side exchange verifies
                        # its explicit test CA; runtime defaults to system TLS trust.
                        page=browser.new_page(ignore_https_errors=True,viewport={'width':1440,'height':900})
                        errors=[]
                        page.on('pageerror',lambda error:errors.append(str(error)))
                        page.goto(url)
                        page.locator('#oidc-login').wait_for()
                        assert page.locator('#lab-login').is_hidden()
                        assert page.locator('#token').is_hidden()
                        page.screenshot(path=str(output/'oidc-login.png'))
                        provider.claims={'acr':'password-only'}
                        page.locator('#oidc-login').click()
                        page.get_by_text('Вход через SSO не подтверждён. Начните новый вход.',exact=True).wait_for()
                        assert page.locator('#shell').is_hidden()
                        provider.claims={}
                        page.locator('#oidc-login').click()
                        page.locator('.stats').wait_for()
                        assert 'oidc:operator' in page.locator('#identity').inner_text()
                        assert 'SSO' in page.locator('#identity').inner_text()
                        page.locator('[data-page="identities"]').click()
                        page.get_by_role('heading',name='Доступ к тенанту',exact=True).wait_for()
                        row=page.get_by_role('row').filter(has_text='oidc:operator')
                        assert row.locator('[data-action="identity-rotate"]').count()==0
                        assert row.locator('[data-action="identity-policy"]').count()==0
                        page.locator('[data-page="sessions"]').click()
                        page.get_by_role('heading',name='Активные сеансы',exact=True).wait_for()
                        page.get_by_text('oidc:operator · SSO / urn:qa:mfa',exact=True).wait_for()
                        page.screenshot(path=str(output/'oidc-sessions.png'))
                        page.locator('#logout').click()
                        page.locator('#oidc-login').wait_for()
                        assert page.locator('#shell').is_hidden()
                        assert not errors,errors
                        (output/'oidc.json').write_text(json.dumps({'status':'passed','failed_mfa':True,
                            'ssologin':True,'session_assurance':True,'logout':True,'page_errors':errors})+'\n',encoding='utf-8')
                        browser.close()
                        print('OIDC Chromium: HTTPS fixture, rejected MFA, SSO, managed identities, sessions, logout — PASS')
                finally:
                    server.shutdown()
                    thread.join()
        finally:
            provider.close()


if __name__=='__main__':
    main()
