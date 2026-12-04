# Проверка версии 0.9.0 — Enterprise Identity

Область: local-lab, OIDC HTTPS fixture, опциональные SQLite/PG профили. Формальная приёмка RFP не заявлена.

## Проверки кандидата

- Реальный Authorization Code + S256 через HTTPS QA issuer, RS256/JWKS, state/browser-bound flow, nonce и одноразовый callback.
- Негативные тесты wrong issuer, audience/azp, nonce, подпись, алгоритм, duplicate kid, stale/missing auth_time/acr, неизвестный sub, неправильный PKCE, replay, TTL, TLS/redirect и origin.
- Signed Ed25519 policy, явный RBAC/ABAC mapping, запрет изменения роли по claims, escalation, подпись/rollback, смена revision и отзыв/восстановление. Fresh MFA для privileged permissions и проверка re-auth.
- Сеансы: idle/absolute TTL, CSRF, local logout/revoke; операторские lab keys для federation tenant блокируются, даже без OIDC-конфигурации.
- SQLite v3→4 и PostgreSQL 001→002 без утраты lab identities/session. RLS и PG HTTP OIDC, архив/restore. Существующие регрессии и Chromium 12 разделов; отдельный браузерный SSO flow.
- OpenAPI 46 операций, матрица 619 требований, контроль версии, audit закреплённых QA/PG/OIDC пакетов.

## Подтверждённый выпуск — 29.11.2026 (UTC+5)

- [CI #46198117022](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46198117022): **success, 6/6 jobs**. Проверенный коммит: `c54684b553515e33e29f11c18d98d97c1847aa9d`.
- Linux: 190 тестов обнаружено, 183 выполнено успешно, 7 PostgreSQL пропущено в общей матрице; Windows: те же 183 успешно, 7 пропущено. PostgreSQL 16: отдельно 7/7, включая миграцию 001→002, импорт и восстановление, федеративный вход и RLS.
- Chromium: 12 разделов, 390px, XSS, JavaScript errors — PASS; отдельный HTTPS OIDC fixture: отказ MFA, SSO, managed identities, assurance, logout — PASS. [Артефакт soc-ui-check](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46198117022/artifacts/15283819119), 2 785 873 байт, хранение 14 дней.
- QA, PostgreSQL и OIDC requirements: `pip-audit` — три результата «No known vulnerabilities found» на момент CI.
- Версия, OpenAPI, traceability, Python compileall и Node синтаксис — PASS.
- [Опубликованный local-lab prerelease v0.9.0](https://github.com/Onmaynec/Bastion-Grid/releases/tag/v0.9.0): 2026-11-28T22:46:07Z UTC; тег и target указывают на проверенный коммит. SHA256SUMS проверен в CI, архив и manifest — OK. Assets:

| Файл | Байт | SHA-256 |
|---|---:|---|
| Bastion-Grid-source.zip | 415684 | `a6928388a4d32b44b70a63b3b3335a609ea1a40801be3f489b2783b5122cdb61` |
| release-manifest.json | 224 | `02bc3d8cf9160d42355682f912ee9cad6e63ce491265a377d81b6e3d097d5d9a` |
| SHA256SUMS | 178 | `2b3327c672eabec899fa2925ed37447844db912feed86a83f12f8e23a07584e2` |

Инженерный критерий локального релиза выполнен. Ограничения production и формальной приёмки остаются без изменений.


## Ограничения

OIDC — one tenant/issuer/client на процесс, IdP обязан гарантировать MFA по принятому acr. Привилегии требуют свежего auth_time, но нет внешнего refresh/SCIM/back-channel revoke, публичного TLS и production break-glass. Политика активируется при запуске; сухая проверка подписи и rev monotonic не заменяют распределённый policy engine. Нет сертификации внешних IdP или formal AT; AT 0/192, OMEGA E2E 0/16.
