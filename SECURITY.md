# Безопасность

Версия 0.11.1 предназначена только для локального стенда с синтетическими данными. Она не заменяет EDR/SIEM, не устанавливает службы автоматически и не выполняет удалённые действия на устройствах. Явно устанавливаемые Windows/Linux службы передают только синтетический heartbeat на loopback.

Не публикуйте ключи, cookies, реальные события и evidence в GitHub Issues. Сообщение об ошибке должно содержать версию, минимальный синтетический reproducer и ожидаемый результат. Если доступен GitHub Private Vulnerability Reporting, используйте его для чувствительных деталей. SLA обработки и внешняя сертификация не заявлены.

Известные границы защиты описаны в `docs/THREAT_MODEL.md` и `docs/acceptance/REPORT-0.11.1.md`.

Collector читает ограниченный набор сведений об ОС. Legacy spool schema 1 не зашифрован; schema 2 использует AES-GCM и обязательна для native service. mTLS enrollment и проверка подписанного offline update доступны в lab-профиле; vendor-signed OS packages и production PKI отсутствуют. Храните конфигурацию и ключ вне Git в каталоге с ограниченными правами; Windows ACL настраивается отдельно. Передача разрешена только через loopback, redirects/proxy отключены.

CLI init не перезаписывает существующие credentials; recover-lab-admin разрешён только доверенному оператору БД при отсутствии действующего полного lab admin. В OIDC tenant recovery lab ключей запрещён. Проверка envelope и evidence v2 обнаруживает случайное повреждение, но не защищает от администратора БД, способного пересчитать хеши. Для закрепления checkpoint нужен независимый доверенный канал.

Импорт Posture доступен полному admin/lead. Идентификатор уязвимости и имя сканера — непроверенные данные импортера. Fixed означает ручное решение с доказательством того же актива, а не подтверждение внешней системой.

OIDC — опциональный loopback профиль, а не публичный production SSO. Trust anchor — явно заданный Ed25519 public key и configured HTTPS issuer; signing private key должен оставаться offline. Не публикуйте client secret, подписанные mappings с реальными subjects или ID tokens. MFA считается подтверждённой только согласно контракту IdP для разрешённых acr. Нет автоматического refresh, SCIM, back-channel logout и публичного TLS.

## mTLS и доставка

Шлюз привязан к loopback, доверяет только заданной CA и зарегистрированному DER fingerprint. Pending/revoked binding исключает lab bearer fallback. Коды enrollment не публикуются. Права на ключи/брокер/CLI — доверенная граница; не размещайте персональные или production данные. JournalBroker локален, не шифрует payload, не поддерживает внешнюю PKI или DR. См. [GATEWAY](docs/runbooks/GATEWAY.md).

Для schema 2 храните spool key отдельно и резервируйте его с отдельным ACL; потеря ключа делает payload недоступным. Старый schema 1 не зашифрован. На Windows ACL задаёт оператор; на POSIX проверяется режим ключа. Локальные выпуски проверяются относительно Ed25519 public key оператора; launcher, ключ доверия и каталоги релизов должны быть недоступны для записи службе. Нет KMS/DPAPI, подписанных ОС-пакетов или автоматической ротации ключа. См. [COLLECTOR_SERVICE](docs/runbooks/COLLECTOR_SERVICE.md).
