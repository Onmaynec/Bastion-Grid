"""Доверенные локальные операции выдачи ключей. Не являются HTTP-маршрутами."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import time
from contextlib import contextmanager

from .core import canonical, require, text_field, uid
from .policy import DEFAULT_POLICY, unrestricted
from .collector_spool import sync_directory

LAB_ROLES = (('operator', 'admin'), ('analyst', 'analyst'),
             ('reviewer-one', 'lead'), ('reviewer-two', 'lead'),
             ('auditor', 'auditor'), ('collector', 'collector'))


def credentials_path(database, tenant, explicit=None):
    if explicit:
        return Path(explicit)
    database = Path(database).resolve()
    tenant_id = hashlib.sha256(tenant.encode()).hexdigest()[:12]
    instance_id = hashlib.sha256(os.fsencode(database)).hexdigest()[:12]
    return database.parent / f'lab-credentials-{tenant_id}-{instance_id}.json'


@contextmanager
def exclusive_output(path):
    """Резервирует новый файл до транзакции; никогда не перезаписывает существующий."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            yield stream
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def write_credentials(stream, credentials):
    json.dump(credentials, stream, indent=2)
    stream.write('\n')
    stream.flush()
    os.fsync(stream.fileno())
    # Directory metadata must be durable before committing the database.


def init_lab(store, tenant, output):
    require(tenant == text_field({'tenant': tenant}, 'tenant'))
    with store.tx() as db:
        require(not db.execute('SELECT 1 FROM identities WHERE tenant=?', (tenant,)).fetchone(),
                'already_initialized', 'Тенант уже инициализирован; ключи не изменены', 409)
        require(not db.execute('SELECT 1 FROM federated_policy WHERE tenant=?', (tenant,)).fetchone(),
                'federated_tenant', 'Для тенанта требуется OIDC', 409)
        with exclusive_output(output) as stream:
            credentials = {}
            for subject, role in LAB_ROLES:
                token = secrets.token_urlsafe(32)
                db.execute('INSERT INTO identities(token_hash,tenant,subject,role,expires,revoked,id,version,policy) '
                           'VALUES(?,?,?,?,?,0,?,1,?)',
                           (hashlib.sha256(token.encode()).hexdigest(), tenant, subject, role, time.time()+86400,
                            uid(), canonical(DEFAULT_POLICY)))
                credentials[subject] = {'role': role, 'token': token}
            write_credentials(stream, credentials)
            sync_directory(Path(output).parent)


def recover_lab_admin(store, tenant, subject, reason, output):
    require(tenant == text_field({'tenant': tenant}, 'tenant'))
    reason = text_field({'reason': reason}, 'reason', 1000)
    require(subject == text_field({'subject': subject}, 'subject', 100))
    with store.tx() as db:
        require(not db.execute('SELECT 1 FROM federated_policy WHERE tenant=?', (tenant,)).fetchone(),
                'federated_tenant', 'Для федеративного тенанта используйте restore-oidc', 409)
        admins = db.execute("SELECT * FROM identities WHERE tenant=? AND role='admin' AND auth_method='lab'",
                            (tenant,)).fetchall()
        require(not any(not r['revoked'] and r['expires'] > time.time() and unrestricted(dict(r)) for r in admins),
                'active_admin', 'Есть действующий полный администратор; используйте штатную ротацию', 409)
        row = next((r for r in admins if r['subject'] == subject and unrestricted(dict(r))), None)
        require(row is not None, 'not_found', 'Не найден существующий полный lab admin', 404)
        token = secrets.token_urlsafe(32)
        with exclusive_output(output) as stream:
            db.execute('DELETE FROM sessions WHERE identity_hash=? AND identity_hash IN '
                       '(SELECT token_hash FROM identities WHERE tenant=?)', (row['token_hash'], tenant))
            db.execute('UPDATE identities SET token_hash=?,expires=?,revoked=0,version=version+1 WHERE tenant=? AND id=?',
                       (hashlib.sha256(token.encode()).hexdigest(), time.time()+86400, tenant, row['id']))
            store.audit(db, {'tenant': tenant, 'subject': 'local-administrator'}, 'identity.lab.recovered',
                        row['id'], {'subject': subject, 'reason': reason})
            write_credentials(stream, {subject: {'role': 'admin', 'token': token}})
            sync_directory(Path(output).parent)
