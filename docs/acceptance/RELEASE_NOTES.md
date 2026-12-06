## BASTION GRID 0.11.1 — Reliability & Security Hardening

- IAM: atomic init, изолированные файлы ключей, локальное recovery без обхода OIDC, проверка полномочий в снимке чтения.
- Telemetry: отдельный бюджет повторов, отсутствие duplicate-only audit flood, корректные ошибки граничных дат.
- SQLite 6 / PostgreSQL 004: проверка envelope при доставке; сохранены прежние ID и broker receipts. Evidence v2 связывает audit sequence с checkpoint, v1 verifier совместим.
- Collector: постоянные ошибки изолируются без потери события, исправные записи продолжают доставляться.
- SOC UI: полные scoped счётчики и последние шесть алертов; presence unknown/online/stale/offline.
- CLI wheel проверяется отдельно в CI, стабилизирован Chromium smoke и обработка disconnect.

[Список задач](https://github.com/Onmaynec/Bastion-Grid/issues) · [Инструкции Local Lab](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/LOCAL_LAB.md)

Патч local-lab: предварительно сохраните резервную копию и ключи, остановите старые процессы, примените миграции без повторного init. Не production EDR, не публичный TLS, не распределённая HA-система; запуск действий на конечных узлах отключён.
