## BASTION GRID 0.11.2 — Operational Resilience

- Раздельные liveness/readiness, контроль heartbeat worker, БД, возраста очереди и резерва диска (#29).
- Основной HTTP: ограничение активных соединений, bounded backlog, общий rate budget, абсолютный deadline сокета, лимит заголовков и однозначный Content-Length, безопасное завершение (#30).
- Первый этап #22: лимит сохранённых событий на tenant (SQLite/PG), атомарный отказ при заполнении, минимальный резерв SQLite. История и legal hold не удаляются.
- Обновлены CLI, OpenAPI, интерфейс телеметрии и эксплуатационные инструкции. Схемы SQLite 6 / PostgreSQL 004 и совместимость evidence v1/v2 сохранены.

[Руководство эксплуатации](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/OPERATIONS.md) · [GitHub Issues](https://github.com/Onmaynec/Bastion-Grid/issues)

Лабораторный prerelease. Остановите старые процессы, сделайте backup, настройте одинаковый storage cap для сервера и gateway; повторное init не требуется. Production TLS, HA/DR, полнофункциональная retention и исполнение действий на устройствах не включены.
