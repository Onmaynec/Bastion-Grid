## BASTION GRID 0.11.3 — Performance & Scalability

- Пакетная обработка до 16 событий, транзакционный кеш опубликованных правил по tenant, однократная оценка составных предикатов (#27).
- Savepoint изолирует ошибку отдельного события; проблема хранилища откатывает весь текущий пакет. Конкурентные worker повторно проверяют состояние перед эффектами, сохраняют unique detection key и порядок непрерывно готовых событий.
- Оконные выборки до 128 кандидатов и групповые запросы связанных объектов: поиск, коллекции, обзор, Posture (#31). Сохраняются tenant scope, ABAC, курсоры и read snapshot.
- Добавлены структурные проверки количества запросов, тесты rollback, concurrency, свежести правил и PostgreSQL. [Воспроизводимый benchmark](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/PERFORMANCE.md).

[Полный отчёт](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/acceptance/REPORT-0.11.3.md) · [GitHub Issues](https://github.com/Onmaynec/Bastion-Grid/issues)

Лабораторный prerelease. Схемы SQLite 6 / PostgreSQL 004, HTTP API и evidence v1/v2 не изменены. Остановите старые процессы, сделайте backup и обновите код без повторного init. SQLite по-прежнему имеет один writer; PostgreSQL сохраняет сериализацию внутри tenant. Измерения на синтетических данных не являются production SLO. Retention, HA/DR и production deployment остаются открытыми задачами.
