# План выполнения RFP R2

Полный объём сохраняется: 508 функциональных и 111 нефункциональных требований, 192 AT, 16 OMEGA E2E. Локальные тесты не заменяют формальную приёмку. Перечень всех идентификаторов и текущие статусы находятся в `acceptance/coverage.json`.

| Этап | Содержание | Условие завершения |
|---|---|---|
| 0.1.0 Local baseline | Транзакционный сквозной lab-контур | Локальные регрессии; **не завершает M1** |
| 0.2.0 Access Control | Лабораторные identities, ротация, сеансы, application ABAC, schema migration | Локальные тесты; **Identity/M1 не завершён** |
| Identity completion | Production TLS, IdP interoperability, refresh rotation, SCIM / back-channel revocation, policy distribution | IAM/TEN P0 и независимая формальная приёмка |
| 0.3.0 Durable telemetry (local) | Реестр источников, квоты, изоляция ошибок, DLQ/retry, показатели очереди | Локальные регрессии; промышленный ingestion не завершён |
| Telemetry completion | Gateway, mTLS enrollment, schema registry, внешний broker | ACK/replay/poison/fairness с реальными инфраструктурными отказами |
| 0.4.0 Local Collector | Foreground heartbeat, SQLite spool, ACK/retry, локальные счётчики и CLI | Локальные регрессии Windows/Linux; endpoint baseline не завершён |
| Endpoint completion | Windows/Linux службы, Event Log/ETW/auditd, encrypted spool, signed update | Совместимость ОС и 24-часовые ресурсные прогоны |
| 0.5.0 Rule Lab and Search | Фильтры, курсор UI, AND/OR, fixtures, snapshot replay | Локальные регрессии; промышленная аналитика не завершена |
| Analytics completion | ClickHouse/search, temporal rules, watermark, replay jobs | Quality suite и R1 search benchmark |
| 0.6.0 Evidence and Response Lifecycle | Отказ/отмена, сохранение EXPIRED, строгий verifier и линейный поиск custody | Локальные регрессии; исполнение отключено |
| Evidence/response completion | PKI/KMS, immutable vault, signatures, agent receipts, bounded reversible actions | Quorum/MFA, TTL, rollback и verifier с trust anchor |
| 0.7.0 Local Posture | Импорт находок, дедупликация, provenance, приоритет, план исправления | Локальные регрессии; промышленный Posture не завершён |
| 0.7.1 Stability & Release Recovery | UI, backup/restore, версия, защищённый выпуск | Зелёный CI и проверенный prerelease; local-lab |
| 0.8.0 Storage Foundation | PostgreSQL lab, RLS, pooling, SQLite import, pagination, outbox | Миграция с сохранением контрольных сумм, отрицательные tenant-пробы, backup/restore |
| 0.9.0 Enterprise Identity | OIDC Code+PKCE, MFA/reauth, сессии и mapping, подписанные политики (lab) | HTTPS IdP fixture, отрицательные проверки, PostgreSQL RLS и Chromium |
| 0.10.0 Telemetry Gateway & Outbox | Доставка outbox, enrollment, mTLS, схема событий и отдельный ingestion gateway | mTLS QA, local journal dedup, retry, poison и broker fault tests; внешняя шина не реализована, действия на узлах отключены |
| 0.11.0 Endpoint Collector Reliability | Службы Windows/Linux, управляемый жизненный цикл, зашифрованный spool, локальная диагностика и безопасное обновление | Обновление без потери очереди, recovery, тесты ОС; удалённое выполнение не включать |
| 0.11.1 Reliability & Security Hardening | IAM recovery, integrity, budgets, collector, dashboard, packaging, QA | Регрессии 15 задач аудита, зелёный CI и local-lab release |
| 0.11.2 Operational Resilience | Liveness/readiness, bounded HTTP, worker heartbeat, защитные лимиты хранилища | Регрессии #29, #30; частичный этап #22, без удаления истории |
| 0.11.3 Performance & Scalability | Пакетный detector, транзакционный кеш правил, оконное чтение с ABAC | Регрессии #27, #31; синтетический benchmark, не production SLO |
| 0.12.0 Posture & SBOM Integration | Локальный SBOM, CMDB mapping, CVE fixture, сверка сканов | Регрессии #40; live feeds, CMDB connectors и webhooks остаются |
| 0.12.1 Retention & Storage Management | Opt-in политики, legal hold, архивы/checkpoints, дедупликация и байтовый cap | Регрессии #22; промышленная retention и физические квоты остаются |
| 0.12.2 Trusted Evidence & Integrity | Offline Ed25519 checkpoint, независимый append-only vault, provenance/hold и pinned verifier | Регрессии #28; физический WORM, KMS/TSA, key rotation остаются |
| OMEGA P4–P8 | Graph/hunting, NDR, cloud/Kubernetes/identity, OT/email/TI, SOAR, UEBA/ML | Изолированные модули, replay, safety и privacy gates |
| OMEGA P9–P10 | Region federation, fencing, KMS grants, supply chain, compliance | DR game days, residency, signed provenance |
| OMEGA P11 | Полная эксплуатационная приёмка | Все AT/E2E, независимая проверка, документация и передача |

Числа 12k EPS R1, 85k steady EPS и 300k surge EPS R2 остаются целевыми показателями, а не результатами этой версии. Нельзя закрывать performance-пункты по unit-тестам SQLite. Нельзя закрывать WIN/MAC signing по сборке исходников без сертификатов, entitlement и проверки на соответствующих ОС.

Этап 0.12.1 покрывает локальное подмножество #22: retention по классам, legal hold, проверяемые архивы и count/byte limits. Этап 0.12.2 закрепляет evidence подписанным checkpoint в независимом lab-vault (#28). Следующие приоритеты — безопасное развёртывание #25 и HA/DR #26. Промышленная IAM-модель, проверка полноты tenant enforcement, физические квоты и безопасное развёртывание PostgreSQL остаются блокерами production. Ни одна лабораторная версия не считается production-ready.

Backlog аудита: [GitHub Issues](https://github.com/Onmaynec/Bastion-Grid/issues). Промышленная retention, production TLS, HA/DR и промышленное WORM/KMS-хранилище evidence остаются целями P0 RFP; лабораторные задачи не означают их полной приёмки.
