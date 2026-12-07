import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from .core import Store, verify, Problem
from .backup import backup_file
from . import __version__
from .operations import DEFAULT_MAX_STORED_EVENTS, DEFAULT_MIN_FREE_BYTES, DEFAULT_MAX_EVENT_BYTES, MIB


def main():
    parser = argparse.ArgumentParser(description='BASTION GRID local engineering lab')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('--db', default='var/bastion.sqlite3', help='SQLite file / credential output directory')
    parser.add_argument('--storage', choices=['sqlite','postgresql'], default='sqlite')
    parser.add_argument('--bound-tenant', help='Required with PostgreSQL; must match the database login')
    parser.add_argument('--max-stored-events', type=int, default=DEFAULT_MAX_STORED_EVENTS,
                        help='Лимит сохранённых событий на tenant; новых записей, без удаления истории')
    parser.add_argument('--max-stored-event-mib',type=int,default=DEFAULT_MAX_EVENT_BYTES//MIB,help='Логический лимит байтов активных event envelopes на tenant')
    parser.add_argument('--min-free-mib', type=int, help='Резерв свободного места для записи SQLite (по умолчанию 64 МиБ)')
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init', help='Создать лабораторные учётные записи')
    init.add_argument('--tenant', default='northstar-lab')
    init.add_argument('--credentials-out', help='Новый файл ключей (без перезаписи)')
    recovery = sub.add_parser('recover-lab-admin', help='Локальное восстановление полного lab admin')
    recovery.add_argument('--tenant', required=True)
    recovery.add_argument('--subject', required=True)
    recovery.add_argument('--reason', required=True)
    recovery.add_argument('--credentials-out', required=True)
    serve = sub.add_parser('serve', help='Запустить только локальный стенд')
    serve.add_argument('--lab', action='store_true', required=True)
    serve.add_argument('--port', type=int, default=8080)
    serve.add_argument('--max-connections', type=int, default=16)
    serve.add_argument('--request-deadline', type=int, default=30, help='Общий срок жизни HTTP-соединения, секунд')
    serve.add_argument('--requests-per-second', type=int, default=120, help='Бюджет новых HTTP-соединений в секунду')
    serve.add_argument('--worker-max-age', type=int, default=60, help='Максимум секунд без успешного цикла worker')
    serve.add_argument('--queue-max-age', type=int, default=300, help='Порог возраста pending/retry для readiness')
    serve.add_argument('--oidc-policy', help='Подписанный файл политики; включает OIDC')
    serve.add_argument('--oidc-public-key', help='Доверенный публичный Ed25519 PEM')
    verify_cmd = sub.add_parser('verify', help='Независимая проверка экспорта')
    verify_cmd.add_argument('bundle')
    verify_cmd.add_argument('--checkpoint')
    vault = sub.add_parser('evidence-vault', help='Независимые подпись и проверка evidence (без БД)')
    vault.add_argument('operation', choices=['inspect', 'seal', 'verify', 'recover'])
    vault.add_argument('--vault', help='Существующий отдельный каталог для одного tenant')
    vault.add_argument('--tenant', required=True)
    vault.add_argument('--bundle', help='Исходный evidence v2 JSON')
    vault.add_argument('--private-key', help='Отдельный Ed25519 PEM только на стороне хранителя')
    vault.add_argument('--public-key', help='Публичный Ed25519 PEM из доверенного канала')
    vault.add_argument('--previous', help='Независимо сохранённый предыдущий receipt (64 hex)')
    vault.add_argument('--head', help='Независимо сохранённый ожидаемый receipt (64 hex)')
    vault.add_argument('--bundle-sha256', help='Ожидаемый canonical bundle SHA-256 из независимого канала (seal/recover)')
    backup = sub.add_parser('backup', help='Согласованный SQLite backup')
    backup.add_argument('destination')
    revoke = sub.add_parser('revoke', help='Отозвать лабораторную учётную запись')
    revoke.add_argument('tenant')
    revoke.add_argument('subject')
    restore=sub.add_parser('restore-oidc',help='Локальное восстановление отозванной OIDC identity')
    restore.add_argument('--tenant',required=True)
    restore.add_argument('--subject',required=True)
    restore.add_argument('--policy',required=True)
    restore.add_argument('--public-key',required=True)
    restore.add_argument('--reason',required=True)
    gateway = sub.add_parser('gateway', help='Отдельный loopback HTTPS/mTLS ingestion')
    gateway.add_argument('--tenant', required=True)
    gateway.add_argument('--port', type=int, default=8443)
    for flag in ('certificate','key','ca'):
        gateway.add_argument('--'+flag, required=True)
    enrollment = sub.add_parser('gateway-enrollment', help='Локальное управление сертификатами коллекторов')
    enrollment.add_argument('--tenant', required=True)
    enrollment.add_argument('operation', choices=['issue','revoke','status'])
    enrollment.add_argument('--collector-id')
    enrollment.add_argument('--fingerprint', help='SHA-256 DER сертификата, lowercase hex')
    enrollment.add_argument('--code-file', help='Новый файл для одноразового кода; существующий не перезаписывается')
    enrollment.add_argument('--ttl', type=int, default=600)
    outbox = sub.add_parser('outbox', help='Доставка и мониторинг outbox')
    outbox.add_argument('--tenant', required=True)
    outbox.add_argument('operation', choices=['dispatch','status','retry'])
    outbox.add_argument('--broker', help='Отдельный SQLite журнал брокера')
    outbox.add_argument('--limit', type=int, default=100)
    outbox.add_argument('--watch', action='store_true')
    outbox.add_argument('--stream', choices=['event','audit'])
    outbox.add_argument('--sequence', type=int)
    outbox.add_argument('--revision', type=int)
    outbox.add_argument('--reason')
    retention=sub.add_parser('retention',help='Явное архивирование и безопасная очистка; по умолчанию выключено')
    retention.add_argument('operation',choices=['status','policy','hold','release-hold','plan','archive','verify','prune'])
    retention.add_argument('--tenant',required=True)
    retention.add_argument('--events-days',type=int)
    retention.add_argument('--audit-delivery-days',type=int)
    retention.add_argument('--version',type=int)
    retention.add_argument('--scope',choices=['tenant','asset','event'])
    retention.add_argument('--resource',help='* для tenant, UUID актива или sequence события')
    retention.add_argument('--stream',choices=['event','audit'])
    retention.add_argument('--limit',type=int,default=100)
    retention.add_argument('--file',help='Отдельный JSON-файл архива (без перезаписи)')
    retention.add_argument('--sha256',help='Ожидаемый SHA-256, полученный отдельным доверенным каналом')
    retention.add_argument('--reason')
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == 'verify':
        try:
            result = verify(json.loads(Path(args.bundle).read_text(encoding='utf-8')), args.checkpoint)
        except (Problem, OSError, ValueError, RecursionError) as error:
            print(json.dumps({'valid': False, 'error_code': error.code if isinstance(error, Problem) else 'invalid_bundle'}))
            raise SystemExit(1) from None
        print(json.dumps(result, indent=2))
        return
    if args.command == 'evidence-vault':
        from .evidence_vault import cli
        try:
            result = cli(args)
        except Problem as error:
            print(json.dumps({'valid': False, 'error_code': error.code}, ensure_ascii=False))
            raise SystemExit(1) from None
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    if args.command=='retention' and args.operation=='verify':
        from .retention import load_archive
        try:
            if not args.file or not args.sha256:
                parser.error('verify требует --file и --sha256')
            doc=load_archive(args.file,args.sha256)
            if doc['tenant']!=args.tenant:
                parser.error('Архив другого tenant')
            print(json.dumps({'valid':True,'id':doc['id'],'stream':doc['stream'],'rows':len(doc['records']),
                              'checkpoint':doc['checkpoint'],'local_integrity_only':True},ensure_ascii=False,indent=2))
        except (Problem,OSError,ValueError):
            parser.error('Архив не прошёл проверку')
        return
    if args.command == 'backup':
        if args.storage != 'sqlite':
            parser.error('PostgreSQL backup uses pg_dump; see docs/runbooks/POSTGRESQL.md')
        try:
            backup_file(args.db, args.destination)
        except (OSError, sqlite3.Error) as error:
            parser.error(f'Не удалось создать резервную копию: {error}')
        print(f'Снимок создан: {args.destination}')
        return
    if not 1 <= args.max_stored_event_mib <= 1024**3:
        parser.error('--max-stored-event-mib: 1–1073741824')
    if args.command=='retention' and args.storage=='sqlite' and not Path(args.db).is_file():
        parser.error('Для retention нужна существующая база')
    if not 1 <= args.max_stored_events <= 100_000_000:
        parser.error('--max-stored-events: 1–100000000')
    if args.min_free_mib is not None and not 1 <= args.min_free_mib <= 1_048_576:
        parser.error('--min-free-mib: 1–1048576')
    if args.command == 'serve' and not (1 <= args.max_connections <= 128 and
            1 <= args.request_deadline <= 120 and 1 <= args.requests_per_second <= 1000 and
            1 <= args.worker_max_age <= 3600 and 1 <= args.queue_max_age <= 86400):
        parser.error('Недопустимые лимиты HTTP: connections 1–128, deadline 1–120, rate 1–1000, worker age 1–3600, queue age 1–86400')
    if args.storage == 'postgresql':
        if args.min_free_mib is not None:
            parser.error('--min-free-mib применяется только к локальному SQLite')
        dsn = os.environ.get('BASTION_POSTGRES_DSN')
        if not dsn or not args.bound_tenant:
            parser.error('PostgreSQL requires BASTION_POSTGRES_DSN and --bound-tenant')
        if args.command in {'init','revoke','restore-oidc','recover-lab-admin','gateway','gateway-enrollment','outbox','retention'} and args.tenant != args.bound_tenant:
            parser.error('Tenant must match --bound-tenant')
        try:
            from .postgres import PostgresStore
            store = PostgresStore(dsn, args.bound_tenant, max_stored_events=args.max_stored_events,max_event_bytes=args.max_stored_event_mib*MIB)
        except (ImportError, RuntimeError):
            parser.error('PostgreSQL unavailable; install requirements-postgres.txt and verify role/migrations')
    else:
        try:
            store = Store(args.db, max_stored_events=args.max_stored_events,
                          max_event_bytes=args.max_stored_event_mib*MIB,
                          min_free_bytes=args.min_free_mib*MIB if args.min_free_mib is not None else DEFAULT_MIN_FREE_BYTES)
        except (Problem, OSError, sqlite3.Error) as error:
            parser.error(error.message if isinstance(error, Problem) else 'Не удалось открыть SQLite; проверьте хранилище')
    try:
        run_command(args, parser, store)
    finally:
        store.close()


def run_command(args, parser, store):
    if store.migration_backup:
        print(f'Перед миграцией сохранён snapshot: {store.migration_backup}')
    if args.command in ('init', 'recover-lab-admin'):
        from .bootstrap import credentials_path, init_lab, recover_lab_admin
        output = credentials_path(args.db, args.tenant, args.credentials_out)
        try:
            if args.command == 'init':
                init_lab(store, args.tenant, output)
            else:
                recover_lab_admin(store, args.tenant, args.subject, args.reason, output)
        except (Problem, OSError, sqlite3.Error) as error:
            parser.error(error.message if isinstance(error, Problem) else 'Не удалось сохранить ключи; проверьте назначение и БД')
        print(f'Ключи на 24 часа: {output}. Это не production identity.')
    elif args.command == 'serve':
        from .server import Server
        federation=None
        if args.oidc_policy or args.oidc_public_key:
            if not args.oidc_policy or not args.oidc_public_key or not 1<=args.port<=65535:
                parser.error('OIDC требует policy, public key и фиксированный loopback port')
            try:
                from .oidc_policy import load_signed
                from .oidc import Federation
                from cryptography.exceptions import InvalidSignature
                document,digest=load_signed(args.oidc_policy,args.oidc_public_key)
                federation=Federation(store,document,digest,os.environ.get('BASTION_OIDC_CLIENT_SECRET'),
                                      f'http://127.0.0.1:{args.port}/api/v1/oidc/callback')
            except ImportError:
                parser.error('Установите requirements-oidc.txt')
            except (OSError,ValueError,TypeError,Problem,InvalidSignature,sqlite3.Error):
                parser.error('OIDC не запущен: проверьте подпись, срок, issuer, ключ и хранилище')
        with Server(('127.0.0.1', args.port), store, federation, max_connections=args.max_connections,
                    request_deadline=args.request_deadline, requests_per_second=args.requests_per_second,
                    worker_max_age=args.worker_max_age, queue_max_age=args.queue_max_age) as server:
            if federation:
                print('OIDC включён: человеческие lab-ключи тенанта отключены')
            print(f'BASTION GRID • local lab • http://127.0.0.1:{server.server_port}', flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    elif args.command == 'gateway':
        from .gateway import Gateway, server_context
        try:
            context = server_context(args.certificate, args.key, args.ca)
            with Gateway(('127.0.0.1', args.port), store, args.tenant, context) as server:
                print(f'BASTION GRID mTLS Gateway • https://127.0.0.1:{server.server_port}', flush=True)
                server.serve_forever()
        except KeyboardInterrupt:
            pass
        except (OSError, ValueError, Problem):
            parser.error('Gateway не запущен; проверьте TLS и tenant')
    elif args.command == 'gateway-enrollment':
        from .gateway_access import Enrollment
        try:
            enrollment = Enrollment(store, args.tenant)
            if args.operation == 'issue':
                if not all((args.collector_id, args.fingerprint, args.code_file)):
                    parser.error('issue требует --collector-id --fingerprint --code-file')
                # Open exclusively before issuing; never overwrite an existing file.
                with open(args.code_file, 'x', encoding='utf-8') as output:
                    output.write(enrollment.issue(args.collector_id, args.fingerprint, args.ttl)+'\n')
                print('Одноразовый код сохранён; прежний bearer и сертификат отключены.')
            elif args.operation == 'revoke':
                enrollment.revoke(args.collector_id)
                print('Сертификат отозван; повторная регистрация требует локального администратора.')
            else:
                print(json.dumps(enrollment.status(), ensure_ascii=False, indent=2))
        except (OSError, ValueError, TypeError, Problem, sqlite3.Error):
            parser.error('Операция enrollment не выполнена; проверьте параметры/сертификат/источник')
    elif args.command=='retention':
        # Like backup/outbox/recovery: trusted local database operator, no HTTP
        # deletion endpoint and no automatic scheduler.
        p={'tenant':args.tenant,'subject':'local-retention','role':'admin'}
        r=store.retention
        try:
            if args.operation=='status':
                result=r.status(p)
            elif args.operation=='policy':
                result=r.configure(p,events_days=args.events_days,audit_delivery_days=args.audit_delivery_days,
                                   version=args.version,reason=args.reason)
            elif args.operation in ('hold','release-hold'):
                result=r.hold(p,args.scope,args.resource,active=args.operation=='hold',version=args.version,reason=args.reason)
            elif args.operation=='plan':
                result=r.plan(p,args.stream,args.limit)
            elif args.operation=='archive':
                if not args.file:
                    parser.error('archive требует --file')
                result=r.archive(p,args.stream,args.file,args.limit)
            else:
                if not args.file or not args.sha256:
                    parser.error('prune требует --file, --sha256 и --reason')
                result=r.prune(p,args.file,args.sha256,args.reason)
            print(json.dumps(result,ensure_ascii=False,indent=2))
        except (Problem,OSError,ValueError,TypeError,sqlite3.Error) as error:
            parser.error(error.message if isinstance(error,Problem) else 'Retention не выполнен; проверьте параметры, архив и БД')
    elif args.command == 'outbox':
        from .outbox import Dispatcher, JournalBroker
        import time
        try:
            if args.operation == 'dispatch':
                if not args.broker:
                    parser.error('dispatch требует --broker')
                path = Path(args.broker).resolve()
                if store.path and (path == Path(store.path).resolve() or
                        (path.exists() and os.path.samefile(path,store.path))):
                    parser.error('Брокер должен быть отдельным файлом')
                dispatcher = Dispatcher(store,args.tenant,JournalBroker(path,args.tenant))
                while True:
                    result = dispatcher.run(args.limit)
                    print(json.dumps(result,ensure_ascii=False),flush=True)
                    if not args.watch:
                        break
                    time.sleep(1)
            elif args.operation == 'status':
                print(json.dumps(Dispatcher(store,args.tenant).status(),ensure_ascii=False,indent=2))
            else:
                Dispatcher(store,args.tenant).retry(args.stream,args.sequence,args.revision,args.reason)
                print('Сообщение возвращено в очередь.')
        except KeyboardInterrupt:
            pass
        except (OSError,ValueError,TypeError,Problem,sqlite3.Error):
            parser.error('Outbox: проверьте параметры, состояние базы или привязку брокера')
    elif args.command == 'restore-oidc':
        try:
            from .oidc_policy import load_signed,restore_identity
            from cryptography.exceptions import InvalidSignature
            document,digest=load_signed(args.policy,args.public_key)
            if document['tenant']!=args.tenant:
                raise ValueError('tenant mismatch')
            restore_identity(store,document,digest,args.subject,args.reason)
        except ImportError:
            parser.error('Установите requirements-oidc.txt')
        except (OSError,ValueError,TypeError,Problem,InvalidSignature,sqlite3.Error):
            parser.error('Не удалось восстановить OIDC identity; проверьте активную политику и subject')
        print('OIDC identity восстановлена; требуется новый вход с MFA')
    elif args.command == 'revoke':
        with store.tx() as db:
            db.execute('DELETE FROM sessions WHERE identity_hash IN (SELECT token_hash FROM identities '
                       'WHERE tenant=? AND subject=?)', (args.tenant, args.subject))
            changed = db.execute('UPDATE identities SET revoked=1,version=version+1 WHERE tenant=? AND subject=?',
                                 (args.tenant, args.subject)).rowcount
            store.audit(db, {'tenant': args.tenant, 'subject': 'local-administrator'},
                        'identity.revoked', args.subject, {'changed': changed})
        print(f'Отозвано учётных записей: {changed}')


if __name__ == '__main__':
    # Redirected output must remain valid UTF-8 on Windows as well as Linux.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    main()
