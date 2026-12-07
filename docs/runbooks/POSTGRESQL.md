# Storage Foundation — PostgreSQL 16+ (v0.10.0)

Профиль лабораторный, opt-in. SQLite остаётся по умолчанию. Не публикуйте HTTP server в сеть: публичный TLS/HA, secret management, промышленный broker и endpoint execution не реализованы.

## Подготовка

Используйте отдельную лабораторную БД PostgreSQL 16+, собственные защищённые секреты. Пул подключается только от отдельной роли одного tenant. Установите:

```bash
python -m pip install -r requirements-postgres.txt
```

В административном psql создайте БД и роль без повышенных привилегий; пароль задайте интерактивно (не в Git или shell history):

```sql
CREATE DATABASE bastion_lab;
CREATE ROLE bg_northstar LOGIN INHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
\password bg_northstar
```

В отдельном административном терминале установите BASTION_ADMIN_DSN (libpq DSN, целевая БД). Используйте доверенную административную роль PostgreSQL для миграций и binding, не передавайте этот DSN runtime:

```bash
python -m bastion.pg_admin migrate
python -m bastion.pg_admin bind --tenant northstar-lab --role bg_northstar
```

Миграции транзакционные, ledger хранит SHA-256 всех применённых файлов. Повторный запуск проверяет их и ничего не переписывает. Не изменяйте уже применённые SQL; используйте новый номер. До upgrade остановите серверы и сделайте проверенный backup. Rollback — восстановление предыдущего backup в отдельную БД. Привязку существующего login к другому tenant команда запрещает. Администратор БД доверенный и может обойти RLS; runtime не должен иметь дополнительных ролей, прямых прав на mapping или владеть storage objects.

В runtime терминале используйте только BASTION_POSTGRES_DSN с ролью bg_northstar. Секрет задавайте через защищённое окружение или libpq password file. Удалите BASTION_ADMIN_DSN из runtime окружения.

Для **нового пустого tenant**, без импорта:

```bash
python -m bastion --storage postgresql --bound-tenant northstar-lab init --tenant northstar-lab
python -m bastion --storage postgresql --bound-tenant northstar-lab serve --lab
```

Откройте http://127.0.0.1:8080. CLI сохраняет lab credentials в var/. Другой tenant требует другого LOGIN и отдельного процесса; не переключайте tenant через SET или HTTP header. PostgreSQL server использует свой RLS; SQLite остаётся локальным application-enforced multi-tenant профилем.

## Перенос SQLite schema 3 или 4

1. Остановите источник и все приложения, работающие с целевым tenant. Используйте consistent SQLite backup, созданный штатным backup v0.7.1+.
2. Подготовьте пустой tenant PostgreSQL по инструкции выше, **не запускайте init**. Задайте BASTION_POSTGRES_DSN runtime роли, привязанной к исходному tenant.
3. Выполните импорт:

```bash
python -m bastion.pg_import var/source-backup.sqlite3 --tenant northstar-lab
```

При обновлении PostgreSQL с v0.8.0 сначала выполните pg_dump и `python -m bastion.pg_admin migrate` (002 сохраняет lab identities и sessions; 003 backfill audit/event delivery).

Импорт читает SQLite в read-only snapshot, проверяет schema 3–7, quick_check, foreign_key_check, цепочку audit/evidence. В одной PostgreSQL транзакции переносит 19 таблиц (federated_policy для 4+, gateway_collectors, delivery_target и delivery_queue для schema 5+, policy, holds, archives и tombstones для schema 7), включая live sessions, ID, event/audit seq, квоты, очередь, idempotency, источники и detection keys. Сравнивает count и SHA-256 канонических строк каждой таблицы и checkpoint, восстанавливает tenant counters с учётом архивных event sequence и сверяет count/UTF-8 bytes живых событий. Архивные JSON и broker journal переносите отдельно; индекс архивов не означает наличие самих файлов. Повторный импорт в непустой tenant отклоняется; не существует overwrite. Evidence и credentials не печатаются в отчёте. Для второго tenant выполните отдельно под его LOGIN.

Исторические audit/event записи формируют delivery ledger. Для schema 5/6 исходный delivery state и broker binding сохраняются; для 3/4 записи pending. Доставка — только после явного запуска отдельного диспетчера. См. [GATEWAY](GATEWAY.md). Хранение canonical JSON и libpq JSONB-выражения требуют данных, совместимых с PostgreSQL (например, NUL в JSON не поддерживается); несовместимость или нарушение новых FK откатывают весь импорт. Инструмент рассчитан на лабораторные объёмы, материализует строки для проверки hashes.

Сохраните отчёт переноса и исходный backup. Используйте прежние lab tokens до истечения TTL, не выполните init поверх переноса. Проверьте login, очередь и evidence export. Возврат — остановить PG-профиль, запустить исходную SQLite копию; новые PG-изменения обратно не переносятся.

## Резервное копирование и восстановление

Используйте trusted admin на выделенной БД; pg_dump должен видеть все tenants. Задайте PostgreSQL PGHOST/PGPORT/PGUSER через безопасное окружение, пароль через PGPASSFILE. Не помещайте DSN/пароли в командную строку. Ограничьте разрешения, храните и шифруйте backup как чувствительные данные: он содержит tenant mapping, token hashes, sessions, evidence и audit.

```bash
umask 077
pg_dump -Fc -d bastion_lab -f bastion-lab-verified.dump
sha256sum bastion-lab-verified.dump > bastion-lab-verified.dump.sha256
sha256sum -c bastion-lab-verified.dump.sha256
createdb bastion_restore
pg_restore --exit-on-error -d bastion_restore bastion-lab-verified.dump
```

Убедитесь, что файл назначения ещё не существует. Для восстановления в другом кластере сначала создайте исходные роли/группу с теми же именами и безопасными свойствами (pg_dump не переносит глобальные роли и пароли). Restore только в пустую БД. Проверьте ledger, RLS и вход каждой ролью, counts, checkpoint через экспорт evidence, outbox. Старый backup не удаляйте до проверки. Наличие backup не является тестом RPO/RTO или PITR.

## API pagination

GET коллекции принимают limit=1..500 (default 500), after=next_cursor из последней страницы, возвращают items, limit, next_cursor. У audit cursor целочисленный, у findings — priority:id, у остальных — string ID. Клиент не формирует курсор самостоятельно. Events/search и telemetry/dead-letters сохраняют свои числовые курсоры. После изменения данных обновите список; keyset pagination не является snapshot между запросами. Findings сканирует видимый набор по приоритету. Evidence export сохраняет целую цепочку. 

Для OIDC поверх PostgreSQL выполните [runbook OIDC](OIDC.md). После импорта federation schema 4/5 используется прежняя активная подписанная политика и доверенный ключ; не запускайте human lab fallback.

При переходе на 0.11.1 после backup примените migration 004 под доверенным admin DSN. Она добавляет digest envelope к events; импорт schema 6 проверяет его, schema 3–5 вычисляет из исходного payload. Checkpoint импорта соответствует evidence v2; старые экспортированные v1 bundles остаются проверяемыми.


При переходе на 0.12.1 после backup примените migration 005. Роль runtime не получает общего DELETE на events, audit или ledger. Tenant-bound функция retention проверяет eligible retirement и применяется только после проверки архива серверным кодом. См. [RETENTION](RETENTION.md).

В 0.12.2 schema 005 не меняется. Export v2 из привязанного tenant после импорта/restore можно закрепить через независимый [evidence-vault](EVIDENCE_VAULT.md); для проверки копии DSN не нужен. Сохраняйте vault, trust key и pinned head отдельно от backup БД.
