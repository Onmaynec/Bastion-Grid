# Retention & Storage Management — v0.12.1

**Только Local Lab.** Используйте учебные данные. По умолчанию очистка отключена; включение политики само по себе ничего не удаляет. HTTP/консоль показывают логическую ёмкость, но не предоставляют команды удаления. CLI предназначен доверенному локальному оператору БД (включая PostgreSQL LOGIN конкретного tenant). Нет планировщика purge.

## 1. Классы, сроки и условия

| Класс | Политика | Защита |
|---|---|---|
| Event envelope и его delivery ledger | events_days = 0 (выключено), либо 1–3650 дней от server accepted_at | processed=1 / done, delivery done с проверяемым receipt; нет detection/alert, active hold; неизвестное accepted_at не удаляется |
| Доставленный audit ledger | audit_delivery_days = 0, либо 1–3650 дней от audit.time | done с receipt; при любом active hold тенанта очистка ledger запрещена |
| Audit и PostgreSQL outbox | Сохраняются бессрочно в этом механизме | Не разрывать hash chain; нет DELETE через retention |
| Cases, evidence, response, SBOM/CMDB/CVE snapshots | Сохраняются | Provenance, расследования и legal hold |
| Broker journal, collector spool | Не изменяются | Свои эксплуатационные правила |
| Tombstones и archive manifests | Сохраняются | Dedup, максимальная sequence и история очистки |

Receipt связывает исходный canonical message с идентификатором сообщения и payload integrity. Это зафиксированное локальным dispatcher подтверждение доставки, не повторная проверка физического состояния брокера. Для очистки требуется архив исходного payload и delivery row, включая receipt. Необнаруженная в новых сканах уязвимость не влияет на retention.

## 2. Обновление

Остановите сервер, collector, gateway и dispatcher; сохраните согласованные backup БД и broker. SQLite 7 автоматически создаёт pre-v7 snapshot при обновлении. PostgreSQL 16+: примените migration 005 через trusted admin DSN (см. [POSTGRESQL](POSTGRESQL.md)); сервер использует прежний tenant-bound runtime LOGIN, не admin DSN. Старый код не поддерживает новую схему; откат — восстановление pre-upgrade backup вместе с соответствующим broker/архивами. Импорт SQLite 3–7 сохраняет markers и max event sequence; внешние JSON-архивы копируются отдельно.

## 3. Состояние, версия политики и hold

Команды выполняются для существующей БД. Для PostgreSQL добавьте перед retention `--storage postgresql --bound-tenant northstar-lab` и настройте BASTION_POSTGRES_DSN. Пример для SQLite:

```bash
python -m bastion retention status --tenant northstar-lab
python -m bastion retention policy --tenant northstar-lab --events-days 30 --audit-delivery-days 90 --version 0 --reason "Локальная политика хранения"
```

Версия 0 — отсутствующая политика; дальнейшие изменения используют текущую version. Оба срока обязательны; 0 отключает соответствующий класс. Каждое изменение создаёт audit record. Конфликт версии отклоняется. Политика не переписывает уже сформированные архивы; при изменении политики выберите новый архив.

Legal hold на весь tenant, asset или live event (sequence). Для первого hold — version 0, для снятия — текущая version. Hold не имеет auto-expiry. Операция аудируется. Пример учебного hold на весь tenant:

```bash
python -m bastion retention hold --tenant northstar-lab --scope tenant --resource "*" --version 0 --reason "Сохранить данные расследования"
python -m bastion retention release-hold --tenant northstar-lab --scope tenant --resource "*" --version 1 --reason "Разрешено уполномоченным оператором"
```

`status` возвращает активные hold (до 100) с числом и holds_truncated, политику, текущие count/bytes и накопленное число архивных маркеров. Для asset передайте UUID; для event — положительный sequence. Hold на asset блокирует все события актива; любой hold блокирует audit ledger. События с алертами/детекциями не становятся eligible даже после снятия hold.

## 4. Dry-run → archive → verify → prune

Остановите плановую нагрузку, убедитесь в наличии резервной копии и места для архива/WAL. Доставьте события/аудит в свой **уже привязанный** broker явным dispatcher. Без завершённой доставки кандидатов не будет.

```bash
python -m bastion retention plan --tenant northstar-lab --stream event --limit 100
python -m bastion retention archive --tenant northstar-lab --stream event --limit 100 --file archive-event-001.json
```

`plan` не изменяет данные, показывает sequence и размер payload; `archive` сохраняет до 100 записей одного потока, до 16 МиБ канонического JSON. Файл создаётся исключительно, без overwrite, с fsync и проверкой SHA-256. Никакой очистки при архивировании. Для audit ledger используйте stream audit и отдельный файл. При отсутствии eligible записей архив не создаётся.

Запишите SHA-256 и checkpoint, сохраните архив на независимом носителе с ограничением доступа. Проверьте копию по сохранённому отдельным каналом SHA-256 (не вычисляйте новый хеш повреждённого файла). В командах ниже замените SHA256 на 64 lowercase hex из результата archive:

```bash
python -m bastion retention verify --tenant northstar-lab --file archive-event-001.json --sha256 SHA256
python -m bastion retention prune --tenant northstar-lab --file archive-event-001.json --sha256 SHA256 --reason "Независимая копия проверена"
```

Verify работает offline, без БД. Проверяет формат, payload, receipt и точный хеш файла, не подтверждает подлинность источника. Prune в одной write-транзакции повторно проверяет всю audit chain и сохранённый prefix checkpoint; сверяет актуальные policy/hold, время, отсутствие ссылок, receipt и точную живую запись. Повторно читает файл перед удалением. При несоответствии хотя бы одной записи откатывается весь batch. Маркеры и manifest фиксируются вместе с audit записью retention.pruned и удалением. Повтор завершённого prune возвращает duplicate=true; старый event ID с тем же payload возвращает исходный sequence, конфликт содержимого — 409. Архивные payload не входят в поиск и replay; извлекайте их из проверенной копии. Новые sequence возрастают, архивные идентификаторы не переиспользуются.

Операция уменьшает логическую ёмкость events, но SQLite/PG могут сохранить физические страницы для повторного использования. Не запускайте VACUUM/перепаковку при полном диске: сначала остановите workload, обеспечьте резерв, создайте проверяемый backup, следуйте эксплуатационным инструкциям СУБД. Клиенту нельзя обещать конкретное физическое освобождение bytes. Архив может занимать дополнительное место; не храните единственную копию на том же диске. Архив не шифруется автоматически и не является WORM/подписанным объектом. Не удаляйте файл после prune; восстановление согласованной истории осуществляется из backup вместе с архивами.

## 5. Лимиты и обслуживание

`--max-stored-events` (default 1 000 000) и `--max-stored-event-mib` (default 8192) ограничивают живые envelopes на tenant в обоих storage профилях. UTF-8 bytes считаются по сохранённому server envelope, не только входному JSON. Счётчики создаются миграцией и изменяются в той же transaction. Новый batch, превышающий любой cap, полностью отклоняется; exact retries (в том числе archived ID) не расходуют новую ёмкость. В «Телеметрии» доступны оба показателя. Используйте одинаковые настройки в gateway и основном сервере. Транзакционный резерв свободного диска SQLite сохраняется; низкий резерв означает отказ записи, включая prune. Не обходите его удалением WAL/ledger. Независимые физические квоты PostgreSQL и broker не реализованы.

Синтетическая нагрузочная регрессия предлагает 300 multibyte events в 12 конкурирующих batch, 4 writer, cap 1 МиБ; принимаются 2 целых batch (50), прочие полностью откатываются. Проверяются точные byte counters, повтор и restart. Дополнительный CI PostgreSQL проверяет 100-event overflow и rollback, archive import и tenant scope. Это проверка лимитов, не production throughput/HA/DR. Immutable audit/outbox, evidence/SBOM, markers, внешние архивы и broker продолжают расти; отсутствуют tiered storage, физическая квота полной БД, privacy erasure, внешние anchors и формальная RFP-приёмка.

В 0.12.2 добавлен [отдельный offline vault для evidence v2](EVIDENCE_VAULT.md) с подписанными audit checkpoints. Он не подписывает retention archive JSON, не меняет eligibility/prune или физические квоты.
