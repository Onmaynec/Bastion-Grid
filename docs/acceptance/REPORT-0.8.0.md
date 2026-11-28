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

## Первая сборка

[CI #46195492589](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46195492589), commit fa6b0d3: реальные PostgreSQL 16 tests 4/4 (migration, import, RLS/outbox, dump/restore), Linux и dependency audit прошли. Chromium остановился на устаревшем точном заголовке «Находки · до 500» после перехода на курсорную пагинацию. Локатор приведён к новому заголовку, добавлена проверка загрузки коллекции после 500 строк и HTTP-прогон PostgreSQL. Релиз не был опубликован из-за обязательного browser gate.

## Подтверждённый результат CI и публикации

[Tests #46195708036](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46195708036), commit `331afdd4aef7e304841bc206c389ed82b1784d76`: итог success. 175 unit/integration/HTTP/contract/SQLite tests на каждой из Windows и Linux; 5 PostgreSQL tests пропущены в этой матрице намеренно и отдельно выполнены на PostgreSQL service. Всего 180 различных тестов проходят в комбинированном CI. Генерация OpenAPI/матрицы, compileall, node --check, версия успешны.

PostgreSQL: 5/5 — migration checksum/role rejection, import обоих tenants и dedup, RLS/transactional outbox rollback, pg_dump/pg_restore в отдельную БД, HTTP login/session/API. Клиент pg_dump 16.16. Chromium — 12 разделов, collection pagination сверх 500, filtered cursor, source bindings, quotas, DLQ, composite fixtures, response lifecycle, findings, access, XSS, 390px — PASS. [Артефакт soc-ui-check](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46195708036/artifacts/15284050191). Оба dependency audit (QA и PostgreSQL): известных уязвимостей не найдено.

[Релиз v0.8.0](https://github.com/Onmaynec/Bastion-Grid/releases/tag/v0.8.0) опубликован автоматически как prerelease 29 ноября 2026 (28 ноября 22:17:55 UTC); тег указывает на указанный выше проверенный commit. Артефакты: Bastion-Grid-source.zip, release-manifest.json, SHA256SUMS. Проверка архива и manifest в release job: OK. SHA-256 архива: `357149c628be1a132a9ea416755c790906cc1596289c4ab6a3f6e37c891791a4`.

Критерий локального выпуска 0.8.0 выполнен. Не формальная приёмка RFP R2, не production-ready.
