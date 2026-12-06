# Проверка версии 0.12.0 — Posture & SBOM Integration

## Область

Критерии #40 проверяются в границах Local Lab. Закрытие задачи — после CI и публикации. Поддержка стандартов ограничена явно описанным JSON-подмножеством; формальная валидация всех полей или полноценный источник CVE не заявлены.

| Область | Проверки |
|---|---|
| Импорт | CycloneDX 1.5–1.7 и SPDX 2.3, вложенные компоненты, точные PURL и версия, reject ambiguity, пределы |
| CMDB / CVE | Tenant scope, неизменяемая привязка и ревизия fixture; duplicate/conflict, freshness и точное соответствие |
| Сверка | Stable finding ID, повторы через разные форматы, restart, concurrent retry, stale/conflict, mixed versions, отсутствие и неизвестные версии |
| Исправление | Последний явный fixed_candidate, свежий скан после плана, independent review, новое evidence из кейса того же актива, проверка исходного и нового сканов, CMDB, fixture и evidence |
| Регрессии | Переоткрытие при affected; старый manual import; атомарность, доступ, If-Match, CSRF, курсоры; отдельный тест PostgreSQL |
| UI / контракт | Русская консоль, импорт, просмотр истории и происхождения, 57 API-операций + 2 probes + 3 gateway routes, прежние схемы SQLite 6 / PostgreSQL 004 |

270 автоматизированных тестов в suite, включая 10 PostgreSQL integration. Браузерный smoke и отдельный PostgreSQL job должны пройти в CI. [GitHub Actions](https://github.com/Onmaynec/Bastion-Grid/actions) — фактические результаты проверяемого commit.

Хеши и локальный аудит не защищают от администратора БД, который перепишет и пересчитает историю; утверждения импортера и справочника не подписаны. Нет живых feed/CMDB connectors, webhooks, сопоставления ranges, полного dependency graph, формальных AT/E2E или production-ready статуса. Новая запись не закрывает finding другого источника. См. [runbook](../runbooks/POSTURE.md).
