## BASTION GRID 0.9.0 — Enterprise Identity

- OIDC/SSO (Authorization Code + PKCE S256) для SQLite и PostgreSQL lab: HTTPS discovery/JWKS, RS256 и строгая проверка ID token, state/nonce/browser-bound callback.
- MFA assurance по acr/auth_time, свежая re-auth для привилегий, idle/absolute session TTL, отзыв и явное восстановление.
- Ed25519 signed issuer/sub→role/ABAC mapping, версия/digest и atomic activation; запрет OIDC human lab fallback и rollback.
- SQLite schema 4 и PostgreSQL 002, обновление без потери старых данных. UI показывает SSO/assurance; OpenAPI 46 операций.
- CI: Windows/Linux, real HTTPS fixture, PostgreSQL RLS/upgrade/restore, Chromium 12 разделов и SSO, dependency audit, проверка версии и публикация.

[Настройка OIDC](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/OIDC.md).

Лабораторный prerelease. Не подтверждены внешняя IdP interoperability, production TLS, refresh/SCIM/back-channel logout, performance, полная приёмка OMEGA R2. Реагирование на устройствах отключено.
