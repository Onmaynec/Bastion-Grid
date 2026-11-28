import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from .core import Store, verify, Problem
from .backup import backup_file
from . import __version__


def main():
    parser = argparse.ArgumentParser(description='BASTION GRID local engineering lab')
    parser.add_argument('--version', action='version', version=__version__)
    parser.add_argument('--db', default='var/bastion.sqlite3', help='SQLite file / credential output directory')
    parser.add_argument('--storage', choices=['sqlite','postgresql'], default='sqlite')
    parser.add_argument('--bound-tenant', help='Required with PostgreSQL; must match the database login')
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init', help='Создать лабораторные учётные записи')
    init.add_argument('--tenant', default='northstar-lab')
    serve = sub.add_parser('serve', help='Запустить только локальный стенд')
    serve.add_argument('--lab', action='store_true', required=True)
    serve.add_argument('--port', type=int, default=8080)
    serve.add_argument('--oidc-policy', help='Подписанный файл политики; включает OIDC')
    serve.add_argument('--oidc-public-key', help='Доверенный публичный Ed25519 PEM')
    verify_cmd = sub.add_parser('verify', help='Независимая проверка экспорта')
    verify_cmd.add_argument('bundle')
    verify_cmd.add_argument('--checkpoint')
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
    if args.command == 'backup':
        if args.storage != 'sqlite':
            parser.error('PostgreSQL backup uses pg_dump; see docs/runbooks/POSTGRESQL.md')
        try:
            backup_file(args.db, args.destination)
        except (OSError, sqlite3.Error) as error:
            parser.error(f'Не удалось создать резервную копию: {error}')
        print(f'Снимок создан: {args.destination}')
        return
    if args.storage == 'postgresql':
        dsn = os.environ.get('BASTION_POSTGRES_DSN')
        if not dsn or not args.bound_tenant:
            parser.error('PostgreSQL requires BASTION_POSTGRES_DSN and --bound-tenant')
        if args.command in {'init','revoke','restore-oidc'} and args.tenant != args.bound_tenant:
            parser.error('Tenant must match --bound-tenant')
        try:
            from .postgres import PostgresStore
            store = PostgresStore(dsn, args.bound_tenant)
        except (ImportError, RuntimeError):
            parser.error('PostgreSQL unavailable; install requirements-postgres.txt and verify role/migrations')
    else:
        store = Store(args.db)
    try:
        run_command(args, parser, store)
    finally:
        store.close()


def run_command(args, parser, store):
    if store.migration_backup:
        print(f'Перед миграцией сохранён snapshot: {store.migration_backup}')
    if args.command == 'init':
        with store.connect() as db:
            if db.execute('SELECT 1 FROM identities WHERE tenant=?', (args.tenant,)).fetchone():
                parser.error('Тенант уже инициализирован; существующие ключи не изменены')
        credentials = {}
        for subject, role in [('operator', 'admin'), ('analyst', 'analyst'), ('reviewer-one', 'lead'),
                              ('reviewer-two', 'lead'), ('auditor', 'auditor'), ('collector', 'collector')]:
            credentials[subject] = {'role': role, 'token': store.identity(args.tenant, subject, role)}
        output = Path(args.db).parent / f'lab-credentials-{__import__("hashlib").sha256(args.tenant.encode()).hexdigest()[:12]}.json'
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(credentials, indent=2), encoding='utf-8', newline='\n')
        output.chmod(0o600)
        print(f'Ключи на 24 часа: {output}. Вход в UI — ключ operator. Это не production identity.')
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
        with Server(('127.0.0.1', args.port), store, federation) as server:
            if federation:
                print('OIDC включён: человеческие lab-ключи тенанта отключены')
            print(f'BASTION GRID • local lab • http://127.0.0.1:{server.server_port}', flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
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
