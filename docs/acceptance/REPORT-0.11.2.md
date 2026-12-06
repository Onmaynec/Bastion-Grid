# Проверка версии 0.11.2 — Operational Resilience

## Область

Закрытие #29 и #30 допускается после успешных регрессий и CI. #22 — частичная защита ёмкости, не завершённая retention.

| Область | Проверки |
|---|---|
| Readiness | Успешный пустой цикл, отказ worker и recovery, stale heartbeat, недоступная БД, stale queue, низкий резерв SQLite, Host guard |
| HTTP | Slot exhaustion и release, 429/503, token bucket refill, медленные headers/body, абсолютный deadline, aggregate headers, duplicate Content-Length, bind failure/shutdown, сохранение slot до завершения начатой операции при disconnect |
| Хранение | Atomic rollback при полном лимите, duplicate ACK, конкурентный приём, изоляция tenant, restart, низкий резерв без потери истории, исчезновение БД без автоматического создания новой |
| PostgreSQL | Существующий сценарий SQLite → PG и workflow дополнен проверкой capacity/duplicate/rollback |
| Контракт | 48 API-операций и 2 probes; прежние 3 gateway маршрута, версии и traceability |

Данные синтетические. Локальные тесты и отдельные jobs CI — разные свидетельства; фактическое состояние проверяемого коммита: [GitHub Actions](https://github.com/Onmaynec/Bastion-Grid/actions). До выполнения CI не заявляется опубликованная приёмка.

Нет новых миграций, удаления audit/evidence, production DDoS-защиты, гарантированной физической квоты, независимой формальной приёмки или HA.
