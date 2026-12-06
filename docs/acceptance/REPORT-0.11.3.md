# Проверка версии 0.11.3 — Performance & Scalability

## Область

Критерии #27 (пакеты детекции, профилирование, параллелизм с порядком и dedup) и #31 (устранение N+1, tenant scope и пагинация) покрыты в границах Local Lab. Закрытие задач — после проверки CI и публикации.

| Область | Проверки |
|---|---|
| Детектор | До 16 событий в одной транзакции; 33 события → 3 commit и 3 чтения rules; новая публикация видна между commit; кеш tenant не пересекается; round-robin |
| Ошибки | Изоляция poison event через savepoint; откат текущего пакета при ошибке БД; предыдущие commit сохранены; остановка между event; audit/evidence verifier |
| Конкурентность | Четыре SQLite worker; порядок непрерывно готовых событий, отсутствие дублей; отдельный PostgreSQL тест пересечения транзакций разных tenant и конкуренции внутри tenant, savepoint и проверка RLS |
| ABAC | Пустые и недоступные окна, поиск после скрытого префикса, чужие/потерянные ссылки, assigned-only и sensitivity, parity point get/collections, keyset cursor, live snapshot и отсутствие межзапросного кеша |
| Benchmark | Синтетический SQLite, отдельный таймер и trace SQL; [методика, baseline и результаты](../runbooks/PERFORMANCE.md); структурные ограничения query count в регрессиях |
| Совместимость | 48 операций HTTP API, 2 probes и 3 gateway routes; SQLite schema 6 / PostgreSQL migration 004; evidence v1/v2 |

256 автоматизированных тестов в suite, включая 9 PostgreSQL integration. Внешняя инфраструктура требуется только отдельному CI job PostgreSQL. [GitHub Actions](https://github.com/Onmaynec/Bastion-Grid/actions) — фактический результат проверяемого commit. До прохождения job нельзя считать релиз принятым.

Нагрузочное тестирование RFP и формальная приёмка не завершены. SQLite сохраняет один writer, PostgreSQL — сериализацию внутри tenant; нет утверждения о промышленном throughput, глобальном порядке, полном устранении сканирования или production-ready.
