# Модель угроз локального стенда

Защищаемые данные: credentials, tenant objects, события, версии кейсов, согласования, evidence и журнал. Доверенные компоненты: локальный администратор, процесс приложения и файловая система. Компрометация хоста находится вне гарантий этой версии.

| Угроза | Реализованная мера | Проверка | Остаток |
|---|---|---|---|
| Подмена tenant в JSON | Закрытая схема и scope из identity | test_tenant_from_server_only | PostgreSQL RLS FORCE; SQLite — application enforcement |
| IDOR по известному чужому ID | Tenant в SQL и одинаковый 404 | test_cross_tenant_transition | Добавлен ABAC по связанным объектам; полного property-based suite RFP нет |
| Кража устаревшего сеанса | TTL и проверка revocation в каждом запросе | test_revocation_invalidates_cookie | OIDC idle/absolute TTL и отзыв; refresh/back-channel logout отсутствуют |
| CSRF и DNS rebinding | CSRF, SameSite, Origin, Host allowlist | test_csrf, test_cross_origin_and_host | Только HTTP loopback |
| Повтор сообщения | Unique scoped key + content digest | test_concurrent_dedup | Нет broker replay/partition fault tests |
| Потеря части batch | Одна SQL-транзакция | test_invalid_batch_is_atomic | Нет испытаний power loss |
| Перезапись изменения кейса | If-Match | test_state_machine_version_and_reason | Нет распределённых писателей |
| Самосогласование | Сравнение субъектов, независимые 2 голоса | test_self_approval_even_if_role_elevated | OIDC требует acr/auth_time и свежий MFA для привилегий; Local Lab без MFA |
| Выполнение произвольной команды | Нет dispatcher, allowlist только заявок | test_no_arbitrary_command | Реального response нет |
| Подмена evidence | Body hash в acquisition audit + content hash | test_tampered_payload_and_metadata | Offline подписанный vault с 0.12.2; нет физического WORM |
| Обрезка цепочки | Независимый ожидаемый checkpoint | test_audit_tamper_and_truncation | Pinned head и key из независимого канала; не доказательство свежести до следующего закрепления |
| XSS | Экранирование и CSP | tools/ui_smoke.py | Базовый прогон CI пройден; полный XSS аудит не выполнен |
| DoS | Body 1 МиБ, event 16 КиБ, batch 100, login limit | test_bad_event_time_and_oversize | Нет общих tenant quotas, bounded HTTP thread pool |

Не подключать реальные production endpoints. Использовать синтетические данные. Это граница применимости стенда, а не дополнительное разрешение на выполнение каких-либо действий.

Проверки 0.2.0: `test_events_alerts_cases_evidence_responses_share_scope`, `test_audit_export_rules_replay_cannot_bypass_scopes`, `test_stale_principal_cannot_mutate_after_revocation`, `test_policy_change_blocks_inflight_request`. Доступ ограничивается атрибутами актива, а не анализом содержимого произвольного поля event attributes.

## Дополнительные угрозы OIDC

| Угроза | Контроль | Остаток |
|---|---|---|
| Code injection/replay/login CSRF | state + browser cookie, nonce, S256, consume before exchange, callback exact loopback | In-memory flows теряются при рестарте; TTL 5 мин |
| JWT algorithm/key confusion | RS256 only, pinned issuer discovery/JWKS https origin, unique kid, typed claims, no redirects, no untrusted key URLs | Доверие к настроенному IdP и системному TLS CA |
| Подмена роли/тенанта через claims | Signed explicit issuer/sub mapping, серверный scope, PostgreSQL RLS | Право подписи политики — доверенная административная граница |
| Policy tampering/rollback | Ed25519, canonical digest, monotonic revision, atomic session invalidation | DB administrator и компрометированный runtime вне threat model |
| Stale MFA / старый key fallback | Signed acr/auth_time, session TTL, re-auth 300 с, persistent federation lock | Реальное MFA обеспечивает IdP; нет push revocation/SCIM |
| Утечка credentials | No tokens in logs/storage/browser localStorage; generic callback errors; TLS verification | Локальные HTTP cookies только loopback; не production transport |

## Telemetry Gateway (0.10.0)

Недоверенный клиент не выбирает tenant: TLS цепочка + fingerprint + одноразовый enrollment, tenant process binding, live collector и source/asset scope. Reject неизвестного/отозванного сертификата, старого bearer, поддельных claims и replay кода; код хранится хешированным. Злоупотребление доверенной CA/ключом, локальной DB/CLI или дисковым доступом к broker остаётся за доверенной границей. Ограничены batch/соединения; распределённый DoS, automated PKI, disk exhaustion/retention не решены. Outbox lease/ACK предотвращают устаревшее подтверждение, consumer dedup — повторную logical запись. Необратимого внешнего действия нет; согласованный backup двух хранилищ обязателен.

## Endpoint Collector Reliability (0.11.0)

Шифрование schema 2 защищает payload от чтения и подмены при доступе только к файлу очереди. Оно не защищает от компрометации процесса/ключа или администратора; metadata, размер, счётчики и время повторов видимы. Удаление/откат всей БД на старый валидный snapshot не обнаруживаются криптографически. Миграция не является безопасным стиранием старых страниц и резервных копий. Ключ хранится отдельно в файле, требуется защищённый ACL/0600; KMS, DPAPI и автоматическая ротация не реализованы. Launcher, local public key и каталоги выпусков должны быть защищены от записи service account; подписание и доверие к архиву — ответственность локального оператора. GitHub prerelease не является vendor-signed пакетом. Update offline, rollback явный, только для совместимых схем. Никакого сбора OS-журналов, удалённых команд или скрытого автозапуска.

## Reliability & Security Hardening (0.11.1)

Атомарный bootstrap и локальное recovery защищают от частичной выдачи ключей, но доверяют владельцу БД и ACL. Повторная проверка principal в снимке ограничивает TOCTOU после отзыва. Digest envelope и v2 checkpoint обнаруживают подмену относительно закреплённых hashes, не защищают от привилегированного пересчёта истории. Request budget ограничивает ACK повторы; не заменяет bounded HTTP admission, retention или DDoS-защиту.

## Operational Resilience (0.11.2)

Снижение риска resource exhaustion основной HTTP-службы: фиксированные slots, backlog, общий rate budget, header budget и wall-clock socket deadline. Отказ до чтения запроса best effort, клиент может увидеть закрытие соединения. Deadline не отменяет выполняющийся SQL или уже зафиксированную транзакцию. Probe readiness возвращает только грубые статусы; оператор должен ограничивать доступ loopback. Порог SQLite и cap count не удаляют данные, не заменяют FS quota, резервирование или мониторинг диска PostgreSQL/broker; рост audit и evidence требует отдельной retention-политики.


### Явный retention (0.12.1)

Никакого HTTP endpoint удаления или фонового purge. Оператор БД/CLI доверенный; правомочность policy/hold проверяется в транзакции, stale version конфликтует. Обработка и delivery должны быть завершены, receipt и payload хеши совпасть, события с алертами/детекциями или active hold не удаляются. Архив проверяется по отдельно переданному SHA-256; существующая цепочка audit проверяется до prune, prefix checkpoint должен совпасть. Повреждение/перезапись архивного файла, hold или изменённая запись блокируют transaction. Отдельная копия, ACL, шифрование и независимый anchor — ответственность оператора. Runtime PG role не имеет общего DELETE; ограниченная tenant-bound функция не защищает от доверенного владельца БД, способного подделать метаданные. Scope физического освобождения не включает WAL, broker, immutable evidence/SBOM/audit и исторический PostgreSQL outbox.

### Независимый evidence vault (0.12.2)

| Угроза | Механизм / регрессия | Граница |
|---|---|---|
| Пересчёт истории после checkpoint | Полный audit prefix и pinned previous receipt; test_vault_rejects_rehashed_source_fork_and_rollback | История до genesis доверена источнику |
| Замена/удаление подписанного snapshot, rollback | Ed25519 manifest + digest bundle + внешний head; test_vault_detects_intermediate_and_latest_deletion / test_vault_rejects_tampered_signature_and_metadata | Не подтверждает неизвестный более свежий checkpoint |
| Подделка custody/hold | Сверка actor, case.created/link, legal_hold=true и версий hold audit; test_vault_rejects_unheld_and_forged_provenance | Проверка записанного provenance, не внешняя идентификация человека |
| Конкурентный seal и прерванная запись | fsync + no-replace hardlink, recovery с известным прошлым head и digest; test_vault_concurrent_writers_do_not_overwrite | Требуется поддерживаемая FS, нет production HA/DR |
| Подмена ключа | Внешний trust key и проверка fingerprint, tenant; test_vault_rejects_wrong_tenant_key_and_unpinned_head | Компрометация ключа/реестра исключена из гарантий |

Хранитель и проверяющий — отдельные роли эксплуатации, не дополнительные roles в core. Ключ не находится в БД, HTTP или browser. Сам lab не обеспечивает remote WORM/ACL, физическое шифрование, HSM, key rotation или доверенное время. Подписи retention-архивов, контроль состояния broker, полный RFP остаются вне этого объёма.
