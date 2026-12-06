# Проверка версии 0.12.1 — Retention & Storage Management

## Область

Критерии #22 в пределах Local Lab: политика per class, legal hold, проверяемые архивы и нагрузочные регрессии логических лимитов. Закрытие после CI и публикации. Не является промышленной retention или физической квотой.

| Область | Проверки |
|---|---|
| Политика | Disabled by default, версии сроков, полномочия, tenant scope |
| Очистка | Только done event + delivered receipt, положительный accepted_at, возраст, отсутствие detection/alert/active hold; классы audit/evidence/SBOM защищены |
| Архив | Exclusive write, проверяемый SHA-256, canonical JSON, payload/receipt, audit chain/prefix checkpoint; tamper/stale/conflict — отказ |
| Транзакции | Revalidation hold, политики и живых записей, rollback при отказе audit, concurrent prune и duplicate ingest, sequence monotonic |
| Ёмкость | Синтетически 300 событий/12 batch/4 worker с UTF-8 строками, 1 МиБ cap; 50 принимаются целыми batch, прочие откатываются, counters и restart проверены; PostgreSQL 100-event overflow |
| Совместимость | SQLite 7 / PG 005, upgrade/backup, PostgreSQL tenant import с архивированными маркерами, RLS/no broad DELETE; evidence v1/v2, 57 API operations + 2 probes + 3 gateway routes |

284 автоматизированных теста в suite, включая 11 PostgreSQL integration. [GitHub Actions](https://github.com/Onmaynec/Bastion-Grid/actions) — фактические результаты проверяемого commit. Formal RFP AT/E2E не объявлены пройденными.

Физические квоты СУБД и broker, физическая компактация, WORM/внешние подписи, privacy erasure, tiered storage и retention защищённой истории остаются вне этого локального объёма. Архивы требуют независимой копии и ACL. См. [RETENTION](../runbooks/RETENTION.md).
