## BASTION GRID 0.12.0 — Posture & SBOM Integration

- Импорт CycloneDX 1.5–1.7 JSON и SPDX 2.3 JSON с точными PURL и версиями, локальная CMDB-привязка и неизменяемый CVE fixture (#40).
- Сверка последовательных сканов, сохранение исходного канонического JSON, SHA-256 и происхождения; повтор без дублей, stale/conflict отклоняются.
- Неизвестный или отсутствующий компонент не подтверждает исправление. Для fixed требуется свежий явно исправленный скан с независимым review и evidence того же актива. Новое affected-наблюдение переоткрывает fixed.
- Девять новых API-операций, русская консоль и примеры JSON. 14 новых автоматизированных регрессий, включая PostgreSQL.

[Инструкция](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/POSTURE.md) · [Полный отчёт](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/acceptance/REPORT-0.12.0.md) · [#40](https://github.com/Onmaynec/Bastion-Grid/issues/40)

Лабораторный prerelease. Схемы SQLite 6 / PostgreSQL 004 прежние; сделайте backup и обновите код без повторного init. Импортированные источники не аутентифицированы. Live CVE/CMDB, webhooks, диапазоны версий, dependency graph, внешние подписи и формальная приёмка остаются за пределами релиза.
