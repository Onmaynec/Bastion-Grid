## BASTION GRID 0.12.2 — Trusted Evidence & Integrity

- Offline Ed25519 checkpoint и независимое хранение полного evidence v2 export. Manifest и цепочка receipt связывают tenant, audit prefix, canonical SHA-256, evidence и legal hold. Точный source digest и предыдущий head обязательны (#28).
- Подмена, пересчёт закреплённой истории, rollback, удаление файлов, иной tenant/ключ и нарушение provenance/hold блокируют проверку. Безопасное add-only хранилище, конфликт writer, повтор и ограниченное восстановление receipt.
- Независимая CLI-проверка без БД, credentials и приватного ключа; inspect явно unanchored. Браузер сохраняет исходный HTTP-экспорт без округления чисел; он остаётся неподписанным, SQLite 7 / PostgreSQL 005 и v1/v2 verifier совместимы.
- 20 новых регрессий, включая PostgreSQL, Chromium download и отрицательные криптографические сценарии.

[Инструкция](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/EVIDENCE_VAULT.md) · [Отчёт](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/acceptance/REPORT-0.12.2.md) · [#28](https://github.com/Onmaynec/Bastion-Grid/issues/28)

Local Lab prerelease. Backup и vault храните отдельно; миграций нет. Требуется отдельный доверенный хранитель, независимый реестр head и публичных ключей. Файловый add-only vault не является физическим WORM/KMS/TSA; промышленная приёмка не заявлена.
