# Проверка версии 0.11.1 — Reliability & Security Hardening

## Область

15 задач аудита: #9–#21, #23, #24. Проверки синтетические и относятся к local-lab, а не к формальной приёмке RFP.

| Область | Проверки |
|---|---|
| IAM | Две БД, отказ диска, параллельный init; отзыв полномочий, восстановление с аудитом, запрет OIDC fallback |
| Телеметрия | Повторный ACK, лимит запросов, отсутствие duplicate-only audit; rollback граничных дат |
| Integrity | SQLite 5 → 6, PostgreSQL 004, неизменность broker ID; повреждение envelope/DLQ; sequence tamper и verifier v1/v2 |
| Collector | Сохранение блокированной записи после restart, доставка здоровых записей, ручное восстановление |
| Dashboard | Свыше 500 объектов и ABAC; порядок последних алертов; presence с управляемым временем |
| Transport и packaging | Disconnect в headers/body; wheel из отдельного каталога; Chromium ожидания |

Локальные unit/integration тесты и отдельные jobs CI — разные свидетельства. Проверка PostgreSQL, Chromium, native service и dependency audit требует соответствующей среды. Фактический результат проверяемого коммита — [GitHub Actions](https://github.com/Onmaynec/Bastion-Grid/actions). До выполнения CI опубликованная приёмка не заявляется.

Открытые P0: retention, production TLS, HA/DR, независимое хранение evidence и формальная нагрузочная приёмка. SHA-256 не является независимой подписью; local-lab не предназначен для реальных данных.
