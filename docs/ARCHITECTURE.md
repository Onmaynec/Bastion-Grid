# Архитектура локального контура

Версия 0.12.1 реализует сервер с SQLite-БД или PostgreSQL 16+ и отдельный collector с собственной SQLite-очередью (foreground, Windows SCM или systemd). Здесь проверяется согласованность предметной модели. Промышленная архитектура остаётся целью RFP; этот стенд не является её уменьшенным нагрузочным эквивалентом.

```mermaid
flowchart TD
    B["Браузер SOC"] --> H["HTTP API · loopback"]
    C["Синтетический collector"] --> H
    H --> A["Сессия, роль, tenant scope"]
    A --> D["SQLite WAL / PostgreSQL · транзакции"]
    W["Detection worker"] --> D
    D --> E["Экспорт доказательств"]
    E --> V["Независимый verifier"]
```

## Согласованность

Входящий batch валидируется до вставок. Затем `BEGIN IMMEDIATE` объединяет вставку событий, обновление наблюдаемого актива и аудит. ACK выдаётся после commit с `synchronous=FULL`; фактическая устойчивость зависит от файловой системы и оборудования. При исключении batch откатывается полностью. Подтверждение не означает, что детекция закончилась.

Дедупликация использует UNIQUE `(tenant, source_id, event_id)`. Совпадающее содержимое возвращает исходную sequence. Отличающееся содержимое с тем же ключом возвращает 409. После retention сохраняется retirement tombstone (tenant/source/event, digest, seq, archive_id), поэтому дедупликация действует и после очистки активного payload. Tombstones не истекают автоматически.

Worker выбирает до 100 готовых событий с чередованием тенантов внутри выборки. С v0.11.3 план разбит на группы до 16 событий. Каждая группа обрабатывается в одной write-транзакции: состояние повторно проверяется под блокировкой, правила загружаются один раз на tenant и не сохраняются после commit. Savepoint откатывает частичные эффекты неудачной детекции; ошибка БД откатывает весь текущий пакет, включая уже выполненные эффекты в нём. Три ошибки переводят событие в dead; промежуточные попытки отложены на 1 и 2 секунды. Ошибки хранилища распространяются вызывающему коду: они не превращают события в poison; ранее подтверждённые пакеты сохраняются. Unique effect key не допускает повторного алерта при retry или двух worker.

Источники связываются со stable UUID collector и явным списком активов. Проверка scope, счётчики источника, вставки событий, квоты и аудит входят в одну транзакцию приёма. Полный администратор может вводить лабораторные события только с незарегистрированным source_id; origin отмечает такой ввод. Локальные квоты не заменяют broker, mTLS или retention. Метрики состояния доступны только unrestricted admin/lead/auditor.

Текущий worker выполняет простые независимые предикаты, без временной корреляции, watermark и окон.

Кейс и его timeline изменяются вместе. Каждая запись получает UUID, tenant, автора, UTC-время и version. `If-Match` защищает от перезаписи конкурентного изменения. Текстовое доказательство и ссылка в timeline сохраняются атомарно.

## Доверие

Tenant и роль извлекаются из локальной серверной записи identity. Клиент не задаёт scope через тело. Все чтения предметных объектов используют tenant в SQL-предикате. Это application enforcement, не PostgreSQL RLS. Изолированность от ошибки самого SQL-слоя не доказана.

HTTP-клиенты используют случайные ключи; БД хранит только SHA-256. UI меняет ключ на короткоживущий cookie. Browser mutations требуют CSRF token. Ключ не записывается в localStorage. Cookie не имеет Secure исключительно из-за локального HTTP-профиля. Production-профиля в приложении нет.

Роли проверяются перед операцией. Проверяются tenant ownership связанных asset/case/alert и принадлежность asset выбранному case. В 0.2.0 реализованы ограничения по asset group, четырём уровням sensitivity и case owner. Связанные evidence и response наследуют scope кейса. Региональные ограничения и классификация фактического содержимого событий пока не реализованы. Глобальные audit/export/rules запрещены для ограниченных identities.

## Реагирование

Заявка хранит impact, срок действия, инициатора и список согласующих. Два разных согласующих должны отличаться от инициатора. Согласование после истечения TTL запрещается. Истечение сохраняется worker порциями до 100 заявок с однократным аудитом. Отказ и отмена используют optimistic concurrency; голоса сохраняются. Никаких dispatch и agent receipts нет. APPROVED не означает SUCCEEDED.

## Проверка доказательств

Экспорт читается из одного snapshot. Audit связывает prev_hash и канонический JSON тела. Запись acquisition содержит hash всего evidence object. Verifier проверяет цепочку, checkpoint, комплектность evidence, размеры, хеши содержимого и acquisition link. Алгоритм канонизации: сортировка ключей Python JSON, UTF-8, без пробелов и nonfinite numbers; это локальный формат, не декларация соответствия RFC 8785.

Локальный checkpoint можно передать `verify --checkpoint`. Без независимого доверия к нему экспорт является самопроверяемым, но не аутентифицированным. С 0.12.2 отдельный offline vault закрепляет v2 экспорт Ed25519 manifest; WORM, KMS и защищённые часы остаются вне Local Lab.

## Разделение при дальнейшем развитии

PostgreSQL migrations/RLS и OIDC lab уже введены. Следующим этапом ingestion, analytics и response выделяются в отдельные процессы с workload identities. Перенос UI на TypeScript/React и transport на Go/Rust не должен менять инварианты, проверенные контрактными тестами. Обратная совместимость локальных маршрутов не гарантируется до версии 1.0; целевые пути из RFP будут введены отдельно.

## Изменения identity в 0.2.0

Identity имеет stable UUID, revision и серверную policy. Ротация меняет token_hash, удаляет сеансы и увеличивает revision в одной транзакции. Политика не передаётся клиентом как доверенный claim: она читается из identity row. Мутации перепроверяют текущий token_hash, revision, роль, policy и живой session ID после получения write lock. Это закрывает гонку между HTTP authentication и отзывом доступа до записи.

Миграция 1 → 2 сохраняет старые ключи и присваивает им прежний unrestricted scope для совместимости. Старые cookie-сеансы удаляются. Snapshot исходной БД сохраняется до изменения схемы; при невозможности backup старт прерывается. Миграция не является промышленной системой blue/green upgrade: старые процессы должны быть остановлены.

## Collector в 0.4.0

Collector не разделяет серверную БД. Он хранит ограниченные наблюдения в собственной очереди, отправляет FIFO по одному событию и удаляет строку только после durable ACK. Локальная write-транзакция удерживается до решения об ACK (сетевой timeout 10 секунд), поэтому два процесса не отправляют строку одновременно. Падение после серверного commit до локального удаления даёт повтор с прежним ID, который дедуплицирует сервер.

Cap ограничивает число строк и размер JSON payload, а не физический размер SQLite/journal. Очередь не зашифрована. Секрет читается из отдельного файла при отправке. Binding endpoint/source/asset фиксируется при создании очереди; ключ можно ротировать независимо. 3xx/постоянные 4xx блокируют FIFO до ручного retry; сетевые ошибки и 429/5xx получают сохранённый next_attempt. Это локальный механизм доставки, а не промышленный endpoint agent.

## Аналитика в 0.5.0

Модуль analytics вычисляет одиночные и составные предикаты для worker, replay и fixtures. Глубина выражения фиксирована: all/any над 1–8 условиями. Fixtures ограничены 100 примерами/64 KiB и не сохраняются. Replay открывает read snapshot до чтения правила и событий. Поиск строит SQL только из фиксированных имён полей и параметров; scope применяется до формирования страницы. Чтения идут окнами до 128 кандидатов, ссылки asset/alert/case разрешаются индексированными tenant-scoped IN-выборками в том же снимке; общий evaluator ABAC используется и для точечного get. Порядок ingest_sequence сохранён. Между страницами нет общего snapshot. Временная корреляция, watermark и аналитическое хранилище остаются открытыми задачами.

В 0.6.0 verifier строит отображение evidence ID → hash записи получения за один проход по аудиту, затем проверяет каждый объект без повторного сканирования истории. Проверка seq требует строго возрастающих положительных целых, но номера не являются подписанными. Ошибки структуры преобразуются в Problem; CLI выдаёт JSON valid=false и ненулевой код. Доверенный внешний checkpoint по-прежнему необходим для защиты от пересчитанной истории.

## Учёт находок в 0.7.0

Ручной Posture использует objects(kind=findings); ABI хранения совместим с SQLite 6 / PostgreSQL 004 и обновлёнными SQLite 7 / PostgreSQL 005. Стабильный UUID выводится из tenant/source/asset/external_id. Write-транзакция сериализует конкурентные импорты: одинаковое наблюдение возвращается как duplicate, конфликт откатывает весь batch. Наблюдение неизменно, workflow изменяется отдельно с версией и аудитом. Проверка видимости наследует scope актива и assigned_only. Приоритет вычисляется при чтении из severity и текущей критичности актива. Источник является заявленным именем, не authenticated scanner identity; ingest не делает сетевых запросов.


## Стабилизация в 0.7.1

CLI backup открывает существующий источник read-only, не вызывая миграцию; destination резервируется с O_EXCL, снимок проходит quick_check. При ошибке незавершённый файл удаляется. Миграции используют тот же механизм и прерываются до изменения схемы при невозможности сохранить snapshot. Схема остаётся 3. В UI загрузки привязаны к номеру запроса и текущему сеансу; устаревшие ответы не обновляют DOM. Выпуск запускается только после тестов, проверки QA-зависимостей и браузерного сценария текущего commit в том же workflow.

## Storage Foundation (0.8.0)

- SQLite schema 3 остаётся default. PostgreSQL schema migration 001 отдельно ведёт checksum ledger.
- Один server/worker process обслуживает один tenant под выделенной LOGIN-ролью. RLS FORCE и private role map на session_user; никаких доверенных HTTP tenant headers или изменяемых tenant GUC. Роль не владеет таблицами и не получает BYPASSRLS/CREATEROLE.
- Нормализованы identities, sessions (tenant FK), event metadata, detections (tenant FK), source bindings, idempotency, quotas, audit, counters и outbox. Resource documents и canonical evidence JSON остаются текстовыми, чтобы сохранить байтовую семантику, хеши и совместимость.
- Pool с ограничением числа соединений; snapshot REPEATABLE READ для чтений, advisory transaction lock по tenant для write-транзакций. Между процессами одного tenant сохраняется порядок audit/ACK/worker. Это не проверка throughput или HA.
- AFTER INSERT audit trigger пишет outbox со ссылкой на audit seq и hash. С v0.10.0 delivery ledger и локальный journal broker добавлены; remote execution отсутствует. Исторический аудит при импорте также образует исторический outbox.
- Все коллекции получают cursor pagination; findings глобально по приоритету с ограниченным heap, но просмотром всех видимых находок. Межстраничная согласованность не гарантирована при конкурентном изменении данных. Экспорт доказательств целиком использует единый snapshot.

См. [runbook PostgreSQL](runbooks/POSTGRESQL.md).

## Enterprise Identity (0.9.0)

- Опциональный single issuer/confidential client на tenant; PostgreSQL сохраняет отдельный DB login. SQLite schema 4, PG 002. OIDC-процесс закреплён за одним tenant.
- Временный in-memory flow (5 мин, не более 256) содержит S256 verifier, nonce, state и random browser-bound cookie. Callback одноразовый, только exact loopback, обмен по HTTPS без redirects или ambient proxy. JWT RS256 verifier использует библиотеку PyJWT и только JWKS pinned issuer origin. Проверяются iss, aud/azp, nonce, exp/iat/auth_time, acr и явный sub mapping.
- Offline Ed25519 policy signature и digest, revision monotonic, expiration, неменяемый issuer/client_id и subject binding. Активация новой версии в одной write-транзакции обновляет роли/scopes, закрывает старые сеансы и пишет audit/outbox. Отозванная identity не восстанавливается автоматически. Rollback содержания — новая подписанная revision.
- Crypto ID/access/refresh tokens IdP не сохраняются; local session — random HttpOnly SameSite cookie с хешем в БД, CSRF, idle и абсолютным TTL (до 900 сек; также ограничен ID token exp/auth_time/expiry политики). Высокорисковые операции требуют auth_time не старше 300 сек, новый вход max_age=0 + prompt=login. Lab human fallback для федеративного tenant запрещён; collector сохраняет только свой scoped bearer.
- Это не полноценная промышленная IAM: не реализованы refresh rotation, SCIM, back-channel logout, динамическая доставка политик и публичный TLS transport. IdP обязан гарантировать, что разрешённые acr действительно означают MFA.

## Telemetry Gateway & Outbox (0.10.0)

- Независимый HTTPS/mTLS listener (loopback, tenant-bound), TLS CA + pinned DER fingerprint, одноразовая регистрация, явный отзыв и проверка live identity внутри write transaction. Ключ collector после grant не может обойти шлюз.
- Registry встроенных версий 1/2, canonical lineage и атомарный batch. Admission ACK не означает broker ACK.
- SQLite 5 и PG 003 добавляют gateway_collectors, delivery_target и delivery_queue. INSERT triggers создают delivery row вместе с audit/event, исторические записи backfilled; PG сохраняет immutable audit outbox.
- Claim/lease → отправка вне source tx → ACK compare-and-set. Дедупликация логических сообщений в отдельном SQLite journal. Lease expiration, bounded retry, DLQ/revision; отсутствие брокера не отменяет ранее принятые события.
- API/консоль показывают только метаданные очереди. Внешний broker, partition ordering, промышленная retention и production PKI отсутствуют. Runbook GATEWAY описывает согласованное восстановление.

## Endpoint Collector Reliability (0.11.0)

Schema 2 хранит AES-256-GCM ciphertext payload; AAD связывает sequence с fingerprint endpoint/source/asset. Отдельный 256-bit ключ не хранится в SQLite; счётчики и routing metadata не шифруются. Миграция копирует строки и состояние повторов в новую БД, проверяет и атомарно переключает файл. CLI/lifecycle и updater используют один межпроцессный lock; аварийный выход освобождает его на уровне ОС. Runtime snapshot отделён от данных и не содержит секретов. SCM и systemd запускают тот же цикл heartbeat; без encrypted spool службы не стартуют. Доверенный launcher вне каталога выпусков проверяет подписанный manifest, точный inventory и binding перед загрузкой кода. Активация/rollback меняют указатель только при остановленном collector; очередь остаётся прежней.

## Reliability & Security Hardening (0.11.1)

SQLite 6 / PostgreSQL 004 добавляют SHA-256 envelope; broker ID и audit hash chain прежние. Evidence v2 связывает tenant, sequence и цепочку hash отдельным checkpoint. Чтение выполняет live-проверку principal в снимке; dashboard считает видимые объекты независимо от paging. Presence рассчитывается при чтении: default 60 с, stale после 2 интервалов, offline после 5. Duplicate-only batch не наращивает аудит, но учитывается в отдельном минутном бюджете. Collector изолирует постоянные ошибки в локальном spool.

## Operational Resilience (0.11.2)

Основной HTTP listener loopback использует ограниченные admission slots и token bucket, абсолютный deadline сокета и bounded header parsing. Worker heartbeat хранится в процессе, включая успешные пустые циклы; readiness проверяет актуальность, БД, старую очередь и резерв SQLite, но не раскрывает tenant. При shutdown прерываются сокеты, начатые операции завершают транзакционную границу. Лимит сохранённых событий проверяется после provisional insert в той же write-транзакции (PG — tenant lock), без смены схемы. Отдельная политика reserve для SQLite не является гарантией свободного места после commit. Retention и независимая архивизация остаются отдельными задачами.

## Performance & Scalability (0.11.3)

Детекция хранит кеш только в текущем write batch: новая публикация становится видна в следующей транзакции. SQLite сохраняет один writer, PostgreSQL — advisory lock для каждого tenant. Параллельное чтение/обработка отдельных tenant в PostgreSQL не означает параллельной записи в один tenant. Retry может менять порядок относительно новых событий; строгого глобального порядка нет. Оконные чтения ограничивают число кандидатов и ссылок в памяти, но при редкой видимости и в агрегатах возможен полный проход по tenant. Posture по-прежнему выполняет полный проход для вычисляемого приоритета. См. [benchmark и границы](runbooks/PERFORMANCE.md).


## Posture & SBOM Integration (0.12.0)

В одной write-транзакции проверяется live principal, неизменяемая CMDB-привязка, ревизия fixture и последовательность наблюдений. Новые виды objects: posture_cmdb, posture_feed, posture_scan (неизменяемые), posture_head (последний скан по tenant/активу/источнику). Для SBOM finding сохраняется отдельный детерминированный UUID по tenant/активу/источнику/PURL без версии/vulnerability_id. Все записи проходят существующий аудит и RLS; новых миграций нет. Документ, нормализованные координаты, хеш, импортёр, время и результаты сверки доступны в карточке скана. Точный повтор не меняет историю. Устаревший scan ID или изменённый payload отклоняются.

Сверка не отождествляет источники. Наличие хотя бы одной affected-версии важнее fixed-кандидата. Отсутствие пакета, неизвестная версия или несовместимая ревизия fixture не являются доказательством исправления. Для перехода fixed сервер повторно вычисляет совпадения исходного и последнего сканов под той же ревизией, проверяет их локальный аудит, CMDB, свежесть, полномочия сторон и evidence. Новый affected-скан переоткрывает fixed; подтверждение остаётся в истории. Все отметки являются локальными утверждениями, не аутентификацией сканера. Нет внешнего trust anchor, range matcher, graph, live CVE or CMDB connector; retention для истории остаётся открытой задачей.


## Retention & Storage Management (0.12.1)

SQLite 7 / PostgreSQL 005: retention_policy, retention_holds, retention_archives, retention_tombstones и retention_usage. Триггеры изменяют счётчики live event count/bytes в той же транзакции INSERT/DELETE/UPDATE body; admission проверяет оба ограничения после provisional inserts. Rollback откатывает telemetry counters, queue, audit и usage. SQLite использует autoincrement; PostgreSQL при импорте восстанавливает event counter с учётом заархивированных sequence.

Локальный оператор проходит plan → archive → verify → prune. В read snapshot выбираются до 100 допустимых записей одного класса и полные receipt/payload, вычисляется audit prefix checkpoint. Новый файл записывается эксклюзивно и fsync; архив имеет SHA-256 полного канонического JSON. В write-транзакции повторно проверяются вся цепочка audit и прежняя контрольная точка, текущая версия политики, legal hold, возраст, ссылки, receipt и байтовая идентичность записей. Все маркеры и удаления фиксируются атомарно с записью retention.pruned. PostgreSQL runtime не имеет общего DELETE на events/ledger; tenant-bound SECURITY DEFINER функция проверяет условия и маркер под advisory lock. При импорте маркеры переносятся до audit/events, чтобы trigger не восстановил удалённый ledger.

Audit и его PostgreSQL outbox остаются append-only, evidence/SBOM/cases и связанные события защищены. Срок delivery audit регулирует только done ledger, не исходный audit. Архивы не являются WORM; нет автоматического purge, физического перемещения по storage tiers, гарантии дисковых квот или erasure. Tombstones растут и остаются для дедупликации. [Инструкция](runbooks/RETENTION.md).

### Независимый evidence vault (0.12.2)

Сервер отдаёт полный v2 snapshot с signature=null. Внешний хранитель получает файл и canonical SHA-256 разными доверенными каналами. CLI не создаёт Store и не принимает ключ через HTTP. Manifest подписывается Ed25519 с отдельным domain tag; в подпись входят tenant, порядковый номер, предыдущий receipt, checkpoint, последняя audit sequence/hash, счётчики, digest полного bundle и локальное время. Каждый новый snapshot должен строго продолжать сохранённый audit prefix. Receipt — digest manifest+signature, latest receipt закрепляется вне vault. Проверяющий с доверенным PEM и ожидаемым head проверяет все записи, цепочки, legal hold и provenance без доступа к серверу.

Файловый lab-каталог выделяется оператором на независимом носителе. Publication через fsync временного файла и no-replace hardlink; concurrent seal не перезаписывает историю. Только добавление, никаких delete/update/release evidence hold. Recover проверяет только одно подписанное продолжение прошлого закреплённого head с заранее известным SHA-256. 32 МиБ bundle, 1024 записи / 512 МиБ суммарно; полный snapshot дублирует данные. Привилегированный владелец FS может удалить файлы, но не пройти проверку по ранее закреплённому head. Не физический WORM, не удалённый сервис, не KMS/TSA и не подтверждение истории до genesis. [Runbook](runbooks/EVIDENCE_VAULT.md).
