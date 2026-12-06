# Telemetry Gateway & Outbox — v0.10.0

Профиль: **Local Lab**, синтетические данные. Отдельный HTTPS-listener на `127.0.0.1:8443`, один tenant на процесс. Основной HTTP-API и OIDC-консоль остаются на 8080. Сетевые действия на устройствах не поддерживаются.

## 1. Обновление и резервные копии

Остановите старые процессы сервера, collector и outbox; сохраните резервную копию БД и защищённую копию журналов/ключей. SQLite обновляется до schema 7, автоматически создаётся snapshot pre-v7. PostgreSQL — `python -m bastion.pg_admin migrate` с admin DSN (005); runtime login переиспользуется. Импорт SQLite 3–7 сохраняет исходные event/audit seq, checksum, OIDC, delivery ledger и enrollment state для schema 5+, tombstones и retention policy для schema 7. См. [retention](RETENTION.md): архивы хранятся отдельно, broker не очищается.

Миграция создаёт delivery rows для уже сохранённого audit и событий. Ничего не отправляется самопроизвольно: запуск диспетчера отдельный и явный. При первом запуске исторические данные попадут в указанный журнал, поэтому используйте только синтетические данные и согласованный путь назначения.

## 2. Доверие TLS и подключение

Подготовьте CA (выделенную для лаборатории), сертификат сервера с IP SAN 127.0.0.1 и serverAuth EKU, клиентский сертификат с clientAuth EKU. Срок действия и цепочку проверяет TLS; только TLS ≥1.2, проверка hostname у collector включена. Сертификаты и ключи не генерируются и не выдаются через HTTP. Не используйте CA из интернета, не отключайте проверку TLS, не копируйте приватный ключ CA в каталог шлюза. PKI и дистрибуция ключей — доверенная offline операция. Тестовая CA из tools/gateway_fixture.py только для тестов, не для эксплуатации.

Подготовьте admin и collector обычным способом (см. [ACCESS](ACCESS.md)); в консоли создайте актив и источник, связанный с ID collector и разрешёнными asset UUID. Не передавайте bearer после выдачи привязки.

Пример команд после подготовки PEM-файлов в `var/tls/`:

```bash
# Терминал 1
python -m bastion serve --lab

# Терминал 2
python -m bastion gateway --tenant northstar-lab --port 8443 --certificate var/tls/server.pem --key var/tls/server-key.pem --ca var/tls/ca.pem
```

Определите SHA-256 **DER** клиентского сертификата (не хеш PEM):

```bash
python -c "import ssl,hashlib,pathlib; print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path('var/tls/client.pem').read_text())).hexdigest())"
```

Доверенная offline CLI (под учётной записью владельца БД, не удалённый API):

```bash
python -m bastion gateway-enrollment --tenant northstar-lab issue --collector-id COLLECTOR_UUID --fingerprint LOWERCASE_SHA256 --code-file var/enroll-code.txt --ttl 600
python -m bastion gateway-enrollment --tenant northstar-lab status
```

Код записывается только в новый файл (umask 077 на POSIX; на Windows защищайте ACL самостоятельно), хранится в БД только как SHA-256, действителен 30–3600 сек, связан с tenant/collector/cert fingerprint. Повторный grant заменяет старый сертификат/код и немедленно блокирует предыдущую привязку. Активная подписанная OIDC policy не нужна для trusted offline CLI; доступ к DB/CLI эквивалентен доступу оператора инфраструктуры.

Скопируйте пример `examples/collector-mtls.json` в `var/collector-mtls.json`, укажите source_id/asset_id, реальные пути сертификата, ключа и CA относительно файла. Используйте **новый** spool: URL входит в binding существующего spool. Старую очередь доставьте до выдачи mTLS grant либо сохраните для отдельной ручной миграции; не удаляйте события.

```bash
python -m bastion.collector --config var/collector-mtls.json enroll --code-file var/enroll-code.txt
python -m bastion.collector --config var/collector-mtls.json sample
python -m bastion.collector --config var/collector-mtls.json flush
python -m bastion.collector --config var/collector-mtls.json status
```

После подтверждённого enrollment безопасно удалите файл кода (он уже непригоден для повторного входа). Код нельзя передавать через аргумент командной строки, лог или URL. Клиентский сертификат без enrollment, неизвестный fingerprint, просроченный код, неверный код или отзыв блокируют приём. В случае утраты ACK регистрации проверьте status; если active, повторно регистрироваться не надо. При revoke collector identity доступ также немедленно закрывается. Отозванный fingerprint не откатывается к lab bearer.

```bash
python -m bastion gateway-enrollment --tenant northstar-lab revoke --collector-id COLLECTOR_UUID
```

В PostgreSQL добавляйте перед подкомандой `--storage postgresql --bound-tenant northstar-lab` и задайте BASTION_POSTGRES_DSN с runtime role именно этого tenant. Один экземпляр gateway привязан к одному tenant; не позволяйте клиенту выбирать tenant через заголовок.

## 3. Схемы и приём

[OpenAPI gateway](../../spec/gateway-openapi.json): POST /api/v1/gateway/enroll, GET /api/v1/gateway/schemas, POST /api/v1/events/ingest. Клиентский сертификат обязателен для всех трёх. Без валидной цепочки соединение отклоняется на TLS, HTTP-ответа нет. Заголовки Authorization, Cookie, Origin не поддерживаются. Gateway ограничен 16 одновременными соединениями, таймаутом сокета 5 секунд, batch до 100 событий, HTTP body до 1 MiB, событием до 16 KiB. Не используется доверие к X-Forwarded-*.

Schema 1 совместима со старым collector; schema 2 требует `attributes.event_type` в формате lowercase ASCII [a-z][a-z0-9_.-]{0,63}. Неизвестная версия или некорректное событие отклоняют весь batch; v1/v2 не требуют внешних схем и не допускают динамического кода. Core проверяет целостность, source binding, scope, event_id, квоты. ACK означает commit события и delivery record, не завершение аналитики/доставки брокеру. При потере ACK клиент повторяет тот же event_id и payload. Для одного event_id с другим содержимым — 409.

## 4. Отдельный доставщик

```bash
# новый независимый SQLite журнал, не основная БД
python -m bastion outbox --tenant northstar-lab dispatch --broker var/broker-northstar.sqlite3 --limit 100
python -m bastion outbox --tenant northstar-lab dispatch --broker var/broker-northstar.sqlite3 --watch
python -m bastion outbox --tenant northstar-lab status
```

Dispatcher берёт lease 30 сек, выполняет доставку вне транзакции источника, фиксирует ACK только для текущего lease. Истёкший lease переизбирается. JournalBroker подтверждает полный синхронный commit; идемпотентный ключ SHA-256 от tenant+stream+logical ID, проверка полного canonical envelope. После сбоя между commit и ACK повтор не создаёт вторую запись; конфликт payload с тем же ID отправляется в DLQ. Нет удаления source payload. Пять попыток с exponential backoff; повреждённая запись изолируется сразу. Ошибки и revision доступны в разделе «Телеметрия → Доставка outbox» и GET /api/v1/telemetry/outbox (audit/full scope, свежая MFA при OIDC); не выдаются payload, токены, lease и receipt.

```bash
# После устранения причины: stream, sequence и revision из status
python -m bastion outbox --tenant northstar-lab retry --stream event --sequence 42 --revision 6 --reason "Восстановлен журнал"
```

Retry идемпотентен на стороне брокера, проверяет revision, меняет только delivery state; не редактирует payload и фиксирует аудит. Разрешено несколько worker на tenant (записи сериализованы на claim/ACK), нет гарантии сквозного порядка при retry. Каждый tenant закрепляется за уникальным broker_id в DB; подмена файла чужим журналом не подтверждает доставку. Не создавайте новый пустой журнал при утрате исходного: восстановите оригинальный журнал, проверьте broker_id и контрольные суммы. Поддерживайте согласованный backup **обоих** файлов при остановленных workers; PostgreSQL — pg_dump плюс отдельный broker snapshot. После восстановления сверяйте done/receipts и количество сообщений. Нет распределённой транзакции между двумя БД, поэтому несогласованный откат журнала или основной БД может потребовать ручной сверки; строгое exactly once для внешних side effects не заявлено.

**Границы:** JournalBroker — отдельное локальное устойчивое хранилище, не Kafka/RabbitMQ/NATS. Производственная PKI (issuance, CRL/OCSP, HSM, автоматическая ротация), remote ingress, OCSF mappings, partition ordering, disk retention/HA, брокер со сторонним протоколом и нагрузочные SLO не подтверждены. Хранение payload брокера не зашифровано; защищайте файлы и каталог, следите за объёмом. Не допускайте production трафик и не открывайте loopback через reverse proxy.

В 0.11.1 сохранённый server envelope получает SHA-256; миграция вычисляет hash существующих payload без изменения ID и broker receipt. Перед доставкой несовпадение отправляется в DLQ. Backfill не подтверждает, что исторические записи не были изменены до миграции. Повторный batch расходует отдельный бюджет 10 000 принятых запросов в минуту на tenant, но не квоту новых событий.
