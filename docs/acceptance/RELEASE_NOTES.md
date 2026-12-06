## BASTION GRID 0.12.1 — Retention & Storage Management

- Opt-in срок хранения обработанных, доставленных и не связанных с алертами событий, отдельный срок для доставленного audit ledger. Audit/evidence/SBOM и незавершённая доставка защищены.
- Tenant/asset/event legal hold, версии политики, dry-run, эксклюзивный JSON-архив, SHA-256 и audit checkpoint. Только явный prune после повторной проверки; rollback при любом несоответствии (#22).
- Архивные Event ID/digest/sequence остаются в tombstones; duplicate replay не создаёт новую запись и детекцию. Отдельный UTF-8 byte limit и счётчики в «Телеметрии».
- SQLite 7, PostgreSQL 005, импорт SQLite 3–7 с сохранением архивных маркеров и sequence. 14 новых тестов, включая конкурентную нагрузку, backup/restart и PostgreSQL.

[Инструкция](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/runbooks/RETENTION.md) · [Отчёт](https://github.com/Onmaynec/Bastion-Grid/blob/main/docs/acceptance/REPORT-0.12.1.md) · [#22](https://github.com/Onmaynec/Bastion-Grid/issues/22)

Local Lab prerelease. Остановите процессы, сохраните backup и broker journal, примените миграции без повторного init. Retention выключена по умолчанию; архивы хранятся отдельно, не шифруются автоматически. Физические квоты, внешняя WORM/подпись, cleanup защищённой истории и полная промышленная приёмка не заявлены.
