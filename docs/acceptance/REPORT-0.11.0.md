# Проверка версии 0.11.0 — Endpoint Collector Reliability

Статус: кандидат local-lab; результаты удалённого CI и релиза будут записаны после выполнения.

## Проверяемый объём

- Сохранение ID/sequence/retry/счётчиков в миграции, неверный ключ, подмена ciphertext, сбой миграции, ограничение доступа к ключу, crash lock, корректный stop и replay, повреждённая БД.
- Ed25519/SHA-256: stage/activate/rollback, подмена архива/подписи, traversal, symlink, изменение staged release, занятая очередь, запуск только проверенной версии.
- Native SCM/systemd smoke: остановка при недоступном приёмнике, автоматический перезапуск после аварийного exit, ACK исходного event ID, graceful stop.
- Совместимость mTLS, все регрессии сервера, PostgreSQL и 12 разделов Chromium. Версия кода, contract, документации, traceability и выпуска совпадают.

## Границы

Только local-lab, синтетический heartbeat и loopback. Legacy foreground schema 1 не шифруется; служба требует schema 2. Шифруется payload, не весь диск; старые backup не стираются. Нет production PKI, KMS/DPAPI, OS telemetry, подписанных ОС-пакетов, автоматического удалённого rollout, 24/48h performance/offline, production DR и независимой приёмки. Оператор сам проверяет происхождение ZIP и подписывает его доверенным ключом; проект не заявляет vendor signature. Серверная схема SQLite 5 / PostgreSQL 003 неизменна. Все формальные AT/E2E открыты.
