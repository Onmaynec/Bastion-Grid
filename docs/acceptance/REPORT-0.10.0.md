# Проверка версии 0.10.0 — Telemetry Gateway & Outbox

Область: local-lab SQLite/PostgreSQL, synthetic TLS CA, независимый SQLite JournalBroker; production и formal RFP не заявлены.

## Проверки кандидата

- TLS ≥1.2 с обязательным peer cert; без сертификата и с чужой CA handshake отклоняется. Unknown fingerprint, неверный/просроченный/повторный код, отзыв и rotation, stale principal, bearer fallback, source/asset/tenant scope проверены.
- Schema 1/2 registry, strict batch, event_id conflict, durable ACK, duplicate receipt, backpressure и spool.
- Delivery ledger в транзакции исходного события/аудита; rollback, исторический backfill, восстановление после process exit между broker commit и source ACK, lease expiration, stale ACK, concurrent dispatchers, реальный отсутствующий/подменённый broker file, invalid receipt, poison, DLQ и retry по revision.
- SQLite schema 4→5, PG 001→002→003, импорт и восстановление delivery state, RLS; прежние OIDC, API и браузерные регрессии.
- 47 операций основной консоли + 3 gateway API, генерация OpenAPI, traceability 619 требований, версия и dependency audit.

## Подтверждённый выпуск — 29.11.2026 (UTC+5)

- [CI #46253709577](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46253709577): **success, 6/6 jobs**. Проверенный коммит: `84d61d3b7827d32ad45dd128e9327efbc2925722`.
- Linux и Windows: 206 тестов обнаружено, по 198 успешно, 8 PostgreSQL пропущено в общей матрице. Специализированная job PostgreSQL 16: 8/8, включая upgrade 001→002→003, import/restore delivery ledger, RLS и реальный TLS gateway с broker delivery.
- Реальный process exit после broker commit и до ACK, отсутствие/подмена файла брокера, дедупликация и повтор после lease — PASS.
- Chromium: 12 разделов, 390px, outbox status/DLQ, XSS, JavaScript errors — PASS; отдельный HTTPS OIDC fixture — PASS. [Артефакт soc-ui-check](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46253709577/artifacts/15307540028), 2 836 178 байт, хранение 14 дней.
- QA, PostgreSQL и OIDC dependency audit: три результата «No known vulnerabilities found» на момент проверки. Версия, оба OpenAPI, traceability, Python compileall и Node syntax — PASS.
- [Опубликованный local-lab prerelease v0.10.0](https://github.com/Onmaynec/Bastion-Grid/releases/tag/v0.10.0): 2026-11-29T10:45:31Z UTC; тег и target указывают на проверенный коммит. SHA256SUMS проверен в CI, архив и manifest — OK.

| Файл | Байт | SHA-256 |
|---|---:|---|
| Bastion-Grid-source.zip | 450521 | `534d903e0c7dab657596f84243a4f231d6573dd08a206db58d0fc701861b28be` |
| release-manifest.json | 225 | `8961ae17d4414769e2d581f009e5d24ae0ae93723c49b37a9d023d5a9228e3bf` |
| SHA256SUMS | 178 | `b7bbc47e790a0411b88f3d6890087318e09f33e9ecb16badd7ab88fcf4a46213` |

Инженерный критерий локального выпуска выполнен; ограничения production и формальной приёмки не отменены.


## Ограничения

Gateway слушает loopback; offline PKI, один tenant на процесс, нет автоматической выдачи/CRL/OCSP/remote ingress. Журнал брокера локальный, отдельный и устойчивый, без внешнего протокола, шифрования, retention и partition ordering. Повтор логического сообщения дедуплицируется, но распределённая exactly-once транзакция и внешние side effects не заявлены. При восстановлении нужны согласованные копии core и broker; при утрате журнала требуется ручная сверка. OIDC interoperability, production PKI/HA, performance и формальная приёмка остаются открыты. AT 0/192, OMEGA E2E 0/16.
