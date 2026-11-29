# Проверка версии 0.10.0 — Telemetry Gateway & Outbox

Область: local-lab SQLite/PostgreSQL, synthetic TLS CA, независимый SQLite JournalBroker; production и formal RFP не заявлены.

## Проверки кандидата

- TLS ≥1.2 с обязательным peer cert; без сертификата и с чужой CA handshake отклоняется. Unknown fingerprint, неверный/просроченный/повторный код, отзыв и rotation, stale principal, bearer fallback, source/asset/tenant scope проверены.
- Schema 1/2 registry, strict batch, event_id conflict, durable ACK, duplicate receipt, backpressure и spool.
- Delivery ledger в транзакции исходного события/аудита; rollback, исторический backfill, восстановление после process exit между broker commit и source ACK, lease expiration, stale ACK, concurrent dispatchers, реальный отсутствующий/подменённый broker file, invalid receipt, poison, DLQ и retry по revision.
- SQLite schema 4→5, PG 001→002→003, импорт и восстановление delivery state, RLS; прежние OIDC, API и браузерные регрессии.
- 47 операций основной консоли + 3 gateway API, генерация OpenAPI, traceability 619 требований, версия и dependency audit.

CI и опубликованный тег обязательны; подтверждённые результаты будут зафиксированы после завершения.

## Ограничения

Gateway слушает loopback; offline PKI, один tenant на процесс, нет автоматической выдачи/CRL/OCSP/remote ingress. Журнал брокера локальный, отдельный и устойчивый, без внешнего протокола, шифрования, retention и partition ordering. Повтор логического сообщения дедуплицируется, но распределённая exactly-once транзакция и внешние side effects не заявлены. При восстановлении нужны согласованные копии core и broker; при утрате журнала требуется ручная сверка. OIDC interoperability, production PKI/HA, performance и формальная приёмка остаются открыты. AT 0/192, OMEGA E2E 0/16.
