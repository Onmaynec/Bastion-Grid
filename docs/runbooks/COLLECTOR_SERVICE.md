# Endpoint Collector Reliability — v0.11.0

Только лабораторный режим, синтетический heartbeat, числовой loopback 127.0.0.1. Никаких команд с сервера, OS log collection и автоматической установки. Сначала выполните регистрацию источника по [COLLECTOR](COLLECTOR.md) или mTLS enrollment по [GATEWAY](GATEWAY.md). Установите зависимости в отдельное доверенное окружение Python 3.12:

```bash
python -m pip install -r requirements-oidc.txt
```

## Очередь и перенос с 0.10

1. Остановите прежний foreground процесс/службу (0.10 не знает о новом process lock). В защищённом месте сохраните прежнюю SQLite-БД, конфигурацию и секреты отдельно; копируйте БД только после остановки/закрытия. Не перезаписывайте существующий backup.
2. Добавьте в конфигурацию поле `spool_key_file` как в [примере](../../examples/collector-encrypted.json); для mTLS вместо token_file остаются certificate/key/ca. Пути относительно файла конфигурации. Spool, token, ключ шифрования, TLS файлы и runtime/lock должны быть отдельными файлами. Создайте ключ от имени будущей service account или задайте владельца/ACL после создания.
3. Для существующей schema 1 выполните migrate-spool. Для пустой очереди schema 2 создаётся при первом sample/status. Ключ не перезаписывается. После переноса проверьте очередь:

```bash
python -m bastion.collector --config /path/to/collector.json keygen
python -m bastion.collector --config /path/to/collector.json migrate-spool
python -m bastion.collector --config /path/to/collector.json verify-spool
python -m bastion.collector --config /path/to/collector.json doctor
```

Если очередь новая, пропустите migrate-spool и вызовите status перед verify-spool. При ошибке миграции исходный файл остаётся прежним до атомарной замены; не удаляйте его для исправления ошибки. Проверка включает SQLite integrity и аутентификацию каждой строки. Неверный ключ, повреждение или несовместимая схема приводят к отказу, не к пересозданию. После schema 2 нельзя запускать v0.10 на той же БД.

На POSIX ключ должен иметь права 0600, владелец — будущая service account. На Windows используйте NTFS ACL: только администраторы/SYSTEM и нужная service account читают ключ; обычные пользователи не должны читать/изменять ключ, config, TLS private key или файлы очереди. Защитите каталоги ещё до создания ключа. Ключ отдельный от API/TLS; резервируйте его отдельно и проверяйте возможность восстановления. AES-GCM шифрует содержимое событий, не всю БД, metadata или backup. Прежний plaintext backup и остатки на диске не стираются автоматически. Нет DPAPI/KMS, auto rotation или восстановления потерянного ключа.

## Linux: systemd

Администратор создаёт выделенного системного пользователя `bastion-collector` без интерактивного login. Code, venv и доверенный launcher принадлежат администратору и доступны службе только на чтение/исполнение. Конфигурация в /etc/bastion, spool в /var/lib/bastion-collector (0700); ключ и credentials доступны для чтения выделенному пользователю. Создавайте/мигрируйте spool от его имени, иначе задайте владельца созданного файла. Service account не должна менять код, public key и deployment.

Шаблон [bastion-collector.service](../../services/bastion-collector.service) использует подписанный deployment (см. ниже). Для прямого запуска доверенных исходников измените ExecStart на абсолютный путь к Python из venv и `-I -B /opt/bastion/source/tools/collector_entry.py --config /etc/bastion/collector.json`, без deployment/public-key. Проверьте пути и разрешения до копирования unit в /etc/systemd/system. Установите явно:

```bash
sudo install -m 0644 services/bastion-collector.service /etc/systemd/system/bastion-collector.service
sudo systemctl daemon-reload
sudo systemctl start bastion-collector
sudo systemctl status bastion-collector
sudo systemctl stop bastion-collector
```

Запуск при загрузке — только по явному `sudo systemctl enable bastion-collector`. Для деинсталляции остановите/disable, удалите unit и daemon-reload. Данные не удаляются автоматически; после подтверждения доставки сохраните/удалите их согласно политике и отзовите collector. Restart ограничен StartLimit; sandbox запрещает запись вне state dir и ограничивает адреса loopback. Требуется systemd, поддерживающий параметры unit; не отключайте sandbox, чтобы скрыть ошибку настройки.

## Windows: Service Control Manager

Скопируйте доверенные исходники/launcher и Python с зависимостями в защищённый программный каталог (например Program Files); службе предоставьте RX. Создайте config и key/credentials в защищённом каталоге, spool в отдельном writable каталоге (например C:\ProgramData\Bastion\data). Из административного терминала:

```powershell
python tools/collector_service_windows.py install --config "C:\ProgramData\Bastion\collector.json" --python "C:\Program Files\Bastion\python\python.exe" --launcher "C:\Program Files\Bastion\source\tools\collector_entry.py"
python tools/collector_service_windows.py start
python tools/collector_service_windows.py status
python tools/collector_service_windows.py stop
python tools/collector_service_windows.py remove
```

Укажите фактические абсолютные пути. Перед start выдайте read/execute для service SID `NT SERVICE\BastionGridCollector` на доверенные код/Python, read на config/key/credentials, Modify только на data/lock/runtime. Служба работает под LocalService, старт demand/manual; recovery ограничен двумя перезапусками с задержкой. Для signed deployment добавьте install options `--deployment` и `--public-key`, указывающие на защищённые пути. Remove требует остановки и не стирает queue/key. Не запускайте две службы с одним spool. Не запускайте foreground одновременно.

## Диагностика

doctor проверяет конфигурацию, доступность credentials/key, режим/схему, integrity и ciphertext без сетевого запроса; при активном lock полная проверка не выполняется. Runtime JSON рядом с spool содержит последнее локальное состояние, не payload/секреты; после SIGKILL это лишь последняя запись, не proof живого процесса. Проверяйте системный статус. Если требуется verify-spool или ручное flush/retry-blocked, сначала остановите службу. При недоступности приёмника сохраняется исходный event ID и очередь повторяет передачу после recovery. При некорректном ACK локальная строка не удаляется. Очередь FIFO, действуют описанные в COLLECTOR лимиты.

## Подписанное offline обновление

Доверие к исходному ZIP оператор проверяет независимо по происхождению и SHA256SUMS релиза. Приватный Ed25519 ключ создаётся и хранится офлайн; публичный ключ доверия закрепите в неизменяемом для службы каталоге. Публикуемый GitHub ZIP не vendor-signed; ниже оператор сам подписывает доверенный архив. На машине подписания:

```bash
openssl genpkey -algorithm ED25519 -out offline-private.pem
openssl pkey -in offline-private.pem -pubout -out update-public.pem
python -m bastion.collector_update sign --archive Bastion-Grid-source.zip --private-key offline-private.pem --output v0.11.0-manifest.json
```

На узле используйте доверенный updater и launcher, совместимые с schema 2; stable launcher копируется отдельно из проверенных исходников. Ни приватного ключа, ни writable code в service data dir. В примере используйте свои пути:

```bash
python -m bastion.collector_update stage --root /opt/bastion/releases --archive Bastion-Grid-source.zip --manifest v0.11.0-manifest.json --public-key /etc/bastion/update-public.pem
# Остановите службу до переключения:
python -m bastion.collector_update activate --root /opt/bastion/releases --config /etc/bastion/collector.json --public-key /etc/bastion/update-public.pem --version 0.11.0
python -m bastion.collector_update status --root /opt/bastion/releases
```

После успешной проверки подписи, хеша архива, безопасных путей, полного inventory и совместимой схемы переключается только указатель current/previous. Launcher повторно проверяет каждый файл перед импортом и проверяет binding под spool lock. Каталог выпусков и pointer доступны для записи административному updater, не сервису; предоставьте службе read/execute на staged files (POSIX владелец/группа и права, Windows ACL). После активации запустите службу и проверьте doctor и доставку. Если требуется откат, остановите её и явно выполните:

```bash
python -m bastion.collector_update rollback --root /opt/bastion/releases --config /etc/bastion/collector.json --public-key /etc/bastion/update-public.pem
```

Откат возможен только к предыдущему проверенному совместимому выпуску, не к 0.10/schema 1. Операция не заменяет и не откатывает данные spool. Нет автоматического скачивания, управления rollout, vendor signature или автоматического rollback. Если подпись или inventory не совпадают, не стартуйте изменённый код.
