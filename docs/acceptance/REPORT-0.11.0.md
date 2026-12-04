# Проверка версии 0.11.0 — Endpoint Collector Reliability

Статус: проверенный и опубликованный лабораторный prerelease. Не production-ready.

## Проверяемый объём

- Сохранение ID/sequence/retry/счётчиков в миграции, неверный ключ, подмена ciphertext, сбой миграции, ограничение доступа к ключу, crash lock, корректный stop и replay, повреждённая БД.
- Ed25519/SHA-256: stage/activate/rollback, подмена архива/подписи, traversal, symlink, изменение staged release, занятая очередь, запуск только проверенной версии.
- Native SCM/systemd smoke: остановка при недоступном приёмнике, автоматический перезапуск после аварийного exit, ACK исходного event ID, graceful stop.
- Совместимость mTLS, все регрессии сервера, PostgreSQL и 12 разделов Chromium. Версия кода, contract, документации, traceability и выпуска совпадают.

## Фактические результаты — 29 ноября 2026

- [GitHub Actions Tests #46256377149](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46256377149) — 6/6 jobs success (Linux, Windows, PostgreSQL, Chromium, dependency-audit, release). Проверенный коммит: `d92e5b8da5f97dc72ed4a97fc7fe12999162fba4`.
- Linux / Windows: обнаружен 221 тест на каждой ОС, 213 успешно; 8 PostgreSQL-тестов в общей матрице пропущены намеренно. Отдельная job PostgreSQL 16: 8/8 успешно. Полный сквозной mTLS-тест использует encrypted spool.
- Реальная служба Linux systemd (transient unit) и Windows SCM (временная отдельная service account LocalService): start → offline 503 → аварийное завершение процесса без ACK → автоматический restart → ACK исходного event ID → штатная остановка → проверка encrypted spool. Обе — PASS; тестовые службы удалены. Развёртывание дистрибутивных пакетов не заявлено.
- Подмена ключа/шифротекста, миграция с ошибкой, блокировка, crash recovery, проверка Ed25519/архива, path traversal, подмена staged release, activate/rollback без потери данных — PASS.
- Первый прогон [#46256168447](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46256168447) выявил Windows-особенность DOS short name временного каталога теста; исправлена канонизация доверенного test root. Проверка запрета ссылок и подписей в launcher сохранена; повторный прогон зелёный.
- Chromium: все 12 разделов, source binding, pagination, posture, XSS, JavaScript errors, mobile 390px; HTTPS OIDC fixture — PASS. [Артефакт soc-ui-check](https://github.com/Onmaynec/Bastion-Grid/actions/runs/46256377149/artifacts/15307764648), 2 829 875 байт, 14 дней хранения.
- QA/PostgreSQL/OIDC dependency audit — три «No known vulnerabilities found» на момент проверки; build contract, traceability, version, Python compileall, Node syntax — PASS.
- [Опубликованный local-lab prerelease v0.11.0](https://github.com/Onmaynec/Bastion-Grid/releases/tag/v0.11.0): 2026-11-29T11:19:05Z UTC, не draft. Тег и release target совпадают с проверенным коммитом. SHA256SUMS проверен в CI; архив и manifest — OK.

| Файл | Байт | SHA-256 |
|---|---:|---|
| Bastion-Grid-source.zip | 486321 | `4eead12f5f22c00e2d7b709b4740f2040fb022a1c87459a851ac07968424f9d5` |
| release-manifest.json | 225 | `e8b98fcf996d2c4df9889086b9619051b4f5501ad93795a20f30a6f6f14196e9` |
| SHA256SUMS | 178 | `222947e35fb80e55584600111ff35baa3e94a940273b2f02af52793a2f8534f8` |

Инженерный критерий local-lab выпуска выполнен; формальная приёмка AT 0/192, OMEGA E2E 0/16.

## Границы

Только local-lab, синтетический heartbeat и loopback. Legacy foreground schema 1 не шифруется; служба требует schema 2. Шифруется payload, не весь диск; старые backup не стираются. Нет production PKI, KMS/DPAPI, OS telemetry, подписанных ОС-пакетов, автоматического удалённого rollout, 24/48h performance/offline, production DR и независимой приёмки. Оператор сам проверяет происхождение ZIP и подписывает его доверенным ключом; проект не заявляет vendor signature. Серверная схема SQLite 5 / PostgreSQL 003 неизменна. Все формальные AT/E2E открыты.
