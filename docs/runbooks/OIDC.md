# Enterprise Identity v0.9.0 — настройка OIDC

**Только локальный стенд.** OIDC опционален, работает с SQLite schema 4 и PostgreSQL 16+ migration 002. Один issuer, client и tenant на процесс. Не публикуйте HTTP console в сеть или через reverse proxy. Доверенные администратор хоста/БД, IdP и владелец ключа подписи.

## Подготовка

1. Сохраните SQLite backup или pg_dump. Обновите PostgreSQL через `python -m bastion.pg_admin migrate` (как в [POSTGRESQL.md](POSTGRESQL.md)); SQLite создаёт pre-v4 snapshot автоматически.
2. Установите закреплённые зависимости: `python -m pip install -r requirements-oidc.txt`.
3. Зарегистрируйте confidential OpenID Connect client у доверенного IdP. Redirect URI **точно** `http://127.0.0.1:8080/api/v1/oidc/callback` (порт можно изменить согласованно с CLI), Code flow, S256 PKCE, RS256 ID-token, client_secret_basic. Discovery, authorization, token и JWKS endpoints должны использовать HTTPS одного origin с issuer, без redirect. IdP должен публиковать поддерживаемые capabilities. Используется системное TLS trust; отключения проверки сертификата нет.
4. Настройте IdP MFA. Выясните у администратора IdP точные значения **acr**, которые удостоверяют MFA (не используйте парольный уровень). Приложение требует подписанные acr и auth_time, не считает произвольный amr доказательством MFA.
5. Сопоставьте стабильные issuer/sub пользователей, а не email или claims роли/групп. В исходном [шаблоне](../../examples/oidc-policy.json) замените все значения-заглушки, expires_at (UTC epoch seconds, не более года), tenant, issuer, client_id, acr и subjects. Имена локальных субъектов начинаются с oidc:. Один admin с полным scope обязателен; рекомендуется зарегистрировать два независимых администратора. Порядок групп в policy лексикографический. Имена и issuer/client_id считаются стабильными после активации.

## Подпись и проверка

Создайте ключ Ed25519 offline (пример OpenSSL):

```bash
umask 077
openssl genpkey -algorithm ED25519 -out oidc-signing-private.pem
openssl pkey -in oidc-signing-private.pem -pubout -out oidc-trust-public.pem
python -m bastion.oidc_policy sign var/oidc-policy.json var/oidc-policy.signed.json --private-key oidc-signing-private.pem
python -m bastion.oidc_policy verify var/oidc-policy.signed.json --public-key oidc-trust-public.pem
```

Private key не копируйте на runtime и не добавляйте в Git; подписывайте только проверенные mapping. Команда verify — dry run формата/подписи, не активирует БД и не проверяет достижимость IdP. SHA-256 canonical document и revision хранятся в таблице federated_policy. Существующий revision разрешён только с тем же digest; меньшая версия и переопределение issuer/client/subject запрещены. Для возврата прежних правил подпишите их под **новой большей** revision, не восстанавливайте ledger вручную.

## Запуск

Задайте `BASTION_OIDC_CLIENT_SECRET` безопасным способом в окружении процесса. Никогда не передавайте secret в аргументе или Git. Для PostgreSQL дополнительно используйте BASTION_POSTGRES_DSN отдельной tenant LOGIN роли. Выделите защищённые файлы policy и public key, не передавайте private key.

```bash
python -m bastion --storage postgresql --bound-tenant northstar-lab serve --lab --port 8080 \
  --oidc-policy var/oidc-policy.signed.json --oidc-public-key oidc-trust-public.pem
```

Для SQLite опустите --storage и --bound-tenant; используйте свою БД. init не нужен для OIDC учётных записей: создаются при первом успешном входе только из подписанного mapping. Активация политики завершает прежние сеансы этого tenant. Операторские lab keys и human bearer для него не работают, даже если сервер затем запустить без OIDC параметров. Collector bearer сохраняется для ограниченного ingestion API.

Откройте **http://127.0.0.1:8080** и нажмите «Войти через SSO». Не используйте localhost для OIDC callback. После успешного входа UI показывает SSO и роль, раздел сеансов — acr. Code, verifier, nonce, IdP access/refresh/ID tokens не сохраняются в БД/JS/localStorage. Только opaque session cookie (HttpOnly/SameSite) и хеш на сервере, CSRF для мутаций. TLS используется для обмена с IdP; console остаётся HTTP loopback.

Сеанс ограничен idle_seconds (30–900), absolute_seconds (60–900), expiry policy, exp ID token и auth_time+max_age. MFA требуется всем OIDC sessions. Для asset/rule/publish/identity/request/approve/audit auth_time не старше 300 с. «Подтвердить MFA» запускает новый flow с max_age=0 + prompt=login и проверкой свежего auth_time. Исходное действие не выполняется автоматически. До 5 активных сеансов на identity. «Выйти» и принудительный revoke закрывают локальные сеансы; IdP SSO session не отзывается.

## Изменение и отзыв доступа

- Редактирование ролей/scope: увеличьте revision, подпишите новый файл, проверьте и перезапустите OIDC-серверы. Активация атомарно меняет mappings, закрывает все прежние сеансы tenant, audit/outbox фиксирует digest. Старый процесс не выдаёт и не принимает OIDC sessions старой revision. Удалённый sub не может войти.
- В UI admin с полным scope может отозвать OIDC identity. Ротация lab token и локальная смена политики OIDC identity запрещены. Обычный пользователь управляет собственными сеансами. Администратор не может отозвать последнего активного unrestricted admin своего auth_method через API.
- Локальный отзыв сохраняется даже при новой revision. Для явного восстановления доверенным оператором после проверки причины и текущей подписанной политики:

```bash
python -m bastion --storage postgresql --bound-tenant northstar-lab restore-oidc \
  --tenant northstar-lab --subject oidc:operator --policy var/oidc-policy.signed.json \
  --public-key oidc-trust-public.pem --reason "Проверенная процедура восстановления"
```

Восстановление не выдаёт ключ/сеанс — повторный вход и MFA обязательны. При истечении policy подпишите новую revision. Защитите доступ к локальному CLI и БД; это trusted administrative recovery, не промышленный break-glass.

## Проверки и ограничения

- CI использует настоящий HTTPS QA IdP, реальные RS256 и Ed25519, один раз обмениваемые коды с S256. Проверены wrong issuer/aud/azp, nonce, bad signature, алгоритм, stale/missing ACR/auth_time, state/cookie/replay, PKCE mismatch, expired flow/session, scope, отзыв, policy rollback, TLS/redirect, PostgreSQL RLS, Chromium. В fixture browser принимает тестовый сертификат, backend проверяет выданный тестовый CA; runtime этого обхода не содержит.
- Конкретные Keycloak/Entra/другие внешние IdP требуют конфигурации и отдельной interoperability/acceptance. Поддерживаются только явно указанные protocol capabilities; нет discovery redirects, HS256, dynamic registration, refresh rotation, SCIM, IdP push revocation, federation multi-issuer, распределённого session/flow service и публичного TLS.
- Сброс IdP сессии/роли автоматически не синхронизируется; revoke локально или активируйте новую signed policy. Это не заявленная production-ready IAM и не формальная приёмка IAM-001…012.

Ссылки на протокол: [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700).
