## BASTION GRID 0.8.0 — Storage Foundation

- SQLite Local Lab остаётся default; введён опциональный PostgreSQL 16+ lab-профиль с pool, RLS FORCE, tenant-local counters и отдельным versioned schema ledger.
- RLS привязывает LOGIN к tenant через session_user, независимо от HTTP tenant и GUC. Составные FK защищают sessions, detections, sources.
- Offline SQLite schema 3 → PostgreSQL: контрольные суммы всех 11 исходных таблиц, сохранение последовательностей и проверка audit/evidence.
- Cursor pagination всех коллекций, transactional outbox без внешнего dispatch; сохранены 12 разделов консоли.
- Публикация проверенного source archive только после Linux/Windows, Chromium, PostgreSQL integration (изоляция/импорт/restore), dependency audit и контроля версии.

[PostgreSQL runbook](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/POSTGRESQL.md)

Это лабораторный prerelease. Production OIDC, TLS, HA, broker, agent execution, performance и формальная приёмка OMEGA R2 не заявляются.
