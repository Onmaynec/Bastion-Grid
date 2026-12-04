## BASTION GRID 0.11.0 — Endpoint Collector Reliability

- AES-256-GCM payload, отдельный ключ, fail-closed, проверенная миграция schema 1 → 2 с сохранением event ID, sequence и состояния повторов.
- Windows SCM и Linux systemd: явная установка, минимальные привилегии, cooperative stop и ограниченные перезапуски после crash.
- Локальная диагностика и проверка очереди; подписанный offline update (Ed25519/SHA-256 inventory), staged activation и ручной rollback.
- Совместимость предыдущей foreground очереди; для службы schema 2 обязательна. Сервер SQLite 5 / PostgreSQL 003 без изменений.
- CI: Linux/Windows, native service smoke, mTLS encrypted spool, PostgreSQL, Chromium 12 разделов, OIDC, audit и версия.

[Настройка collector](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/COLLECTOR_SERVICE.md).

Лабораторный prerelease: только синтетический loopback heartbeat. Нет production EDR, OS event collection, автоматического rollout, vendor-signed MSI/DEB/RPM, KMS или удалённого исполнения. Не формальная приёмка RFP.
