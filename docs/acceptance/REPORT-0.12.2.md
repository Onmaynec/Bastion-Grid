# Проверка версии 0.12.2 — Trusted Evidence & Integrity

## Область

Критерии #28 в пределах Local Lab: подписанные checkpoints и независимое хранение, provenance/legal hold и независимая проверка. Закрытие после CI и публикации. Не является production WORM, доверенным временем или полной формальной custody-приёмкой.

| Область | Проверки |
|---|---|
| Подпись и цепочка | Ed25519 domain-separated manifest, source canonical SHA-256, tenant/key_id, previous receipt, внешний head; изменение payload, подписи, metadata и даже валидно подписанного несогласованного manifest отклоняется |
| Anti-rollback | Продолжение полного audit prefix; пересчитанная source history, старый snapshot, иной ключ/tenant, отсутствие промежуточного или последнего файла — отказ |
| Provenance / legal hold | Полнота acquisitions, content hash/size, actor, case.created и case.evidence_linked, постоянный evidence hold, версии recorded retention hold; полностью пересчитанные подделки provenance отклоняются |
| Хранилище | Atomic no-replace hardlink, fsync, idempotency, конкурентная запись, fault injection, bounded file/total, strict JSON и отсутствие неожиданных файлов; recover одной подписанной записи с известным previous/head digest |
| Независимая проверка | Offline CLI с read-only копией, публичным PEM и независимо сохранённым head, без БД/аккаунта/приватного ключа; inspect явно unanchored |
| Совместимость | SQLite 7 / PostgreSQL 005 без миграций, v1/v2 verify, PG export после import/live append; существующий HTTP export и Chromium download остаются неподписанными, exact int64/float сохраняются без JSON reserialization |

304 теста в suite, включая 12 PostgreSQL integration; 20 дополнительных регрессий. [GitHub Actions](https://github.com/Onmaynec/Bastion-Grid/actions) — фактические результаты проверяемого commit. Formal RFP AT/E2E не объявлены пройденными.

Отдельный хост/ACL/носитель настраивает хранитель. Нет физического WORM, KMS/HSM, key rotation/revocation, доверенного времени, независимой аутентификации истории до genesis, шифрования vault или production DR. Подписывается полный v2 export, не retention archive. [Инструкция](../runbooks/EVIDENCE_VAULT.md).
