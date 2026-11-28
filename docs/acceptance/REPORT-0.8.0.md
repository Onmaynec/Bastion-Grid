# Проверка версии 0.8.0 — Storage Foundation

Проверяемая область: local-lab, SQLite default и опциональный PostgreSQL lab. Не формальная приёмка RFP R2.

## Проверки

- Регрессии SQLite, API и 12 разделов Chromium; проверяются версии, OpenAPI, трассировка, синтаксис JavaScript.
- Cursor pagination после 500 записей, видимый scope, приоритет находок, audit и identities.
- PostgreSQL 16+ service: ledger и отказ изменённой миграции, небезопасная роль, перенос двух tenants из одной SQLite БД, table digests, сохранение evidence, sessions, source bindings, dedup и concurrency. RLS проверяется прямыми SQL-запросами, без application tenant predicate; проверяются запреты cross-tenant write, row_security=off, SET ROLE, доступа к private mapping.
- Transactional outbox: совпадение записей с audit и отсутствие записей после rollback.
- pg_dump / pg_restore в отдельную БД; сравнение evidence bundles и outbox от имени каждой runtime роли.
- Аудит закреплённых QA и PostgreSQL зависимостей, pinned Actions и release gate.

Локальный executor ограничивает сокеты PostgreSQL и Chromium; реальные результаты этих проверок подтверждаются на GitHub Actions. До подтверждения CI статус PostgreSQL и публикации не заявляется успешным.

## Границы

Документы ресурсов хранятся как canonical JSON; нормализованы tenant keys и основные relational tables. Один runtime process на tenant. Операции одного tenant сериализованы; масштабирование/performance/HA ещё не проверены. Outbox хранит записи, но не отправляет их. Нет production identity, TLS, подписанного evidence, enterprise backup/PITR и remote execution. AT 0/192; OMEGA E2E 0/16.
