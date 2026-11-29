## BASTION GRID 0.10.0 — Telemetry Gateway & Outbox

- Отдельный HTTPS/mTLS loopback gateway: выдача одноразового кода, привязка сертификата к живому collector, revoke/rotation, блокировка bearer fallback.
- Schema registry v1/v2, source/asset scope, durable ACK. HTTPS transport collector сохраняет spool.
- SQLite 5 / PostgreSQL 003: transactional audit/event delivery ledger, historical backfill, RLS, совместимый импорт с сохранением delivery state.
- Отдельный JournalBroker, lease/ACK, bounded retry, DLQ и дедупликация после потери ACK; мониторинг в UI/CLI.
- CI: Linux/Windows, реальные сертификаты, PostgreSQL upgrade/import/RLS/restore, Chromium 12 разделов и SSO, contract/version, audit зависимостей.

[Настройка Gateway и Outbox](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/GATEWAY.md).

Лабораторный prerelease. Не внешний распределённый broker, не production PKI, не формальная приёмка RFP. Реагирование на устройствах выключено.
