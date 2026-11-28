# Проверка версии 0.9.0 — Enterprise Identity

Область: local-lab, OIDC HTTPS fixture, опциональные SQLite/PG профили. Формальная приёмка RFP не заявлена.

## Проверки кандидата

- Реальный Authorization Code + S256 через HTTPS QA issuer, RS256/JWKS, state/browser-bound flow, nonce и одноразовый callback.
- Негативные тесты wrong issuer, audience/azp, nonce, подпись, алгоритм, duplicate kid, stale/missing auth_time/acr, неизвестный sub, неправильный PKCE, replay, TTL, TLS/redirect и origin.
- Signed Ed25519 policy, явный RBAC/ABAC mapping, запрет изменения роли по claims, escalation, подпись/rollback, смена revision и отзыв/восстановление. Fresh MFA для privileged permissions и проверка re-auth.
- Сеансы: idle/absolute TTL, CSRF, local logout/revoke; операторские lab keys для federation tenant блокируются, даже без OIDC-конфигурации.
- SQLite v3→4 и PostgreSQL 001→002 без утраты lab identities/session. RLS и PG HTTP OIDC, архив/restore. Существующие регрессии и Chromium 12 разделов; отдельный браузерный SSO flow.
- OpenAPI 46 операций, матрица 619 требований, контроль версии, audit закреплённых QA/PG/OIDC пакетов.

CI и опубликованный тег являются обязательными условиями выпуска; результаты будут зафиксированы после завершения.

## Ограничения

OIDC — one tenant/issuer/client на процесс, IdP обязан гарантировать MFA по принятому acr. Привилегии требуют свежего auth_time, но нет внешнего refresh/SCIM/back-channel revoke, публичного TLS и production break-glass. Политика активируется при запуске; сухая проверка подписи и rev monotonic не заменяют распределённый policy engine. Нет сертификации внешних IdP или formal AT; AT 0/192, OMEGA E2E 0/16.
