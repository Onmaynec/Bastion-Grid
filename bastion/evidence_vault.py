"""Offline, tenant-specific, append-only evidence vault for the Local Lab.

The signing key and pinned receipt belong to independent custodians, not the
SOC server. A filesystem vault is not a hardware WORM or a timestamp authority.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
from datetime import datetime
from pathlib import Path

from .core import ZERO, Problem, canonical, digest, evidence_checkpoint, require, utc, verify

FORMAT = 'bastion-evidence-vault-v1'
DOMAIN = b'BASTION GRID evidence checkpoint v1\n'
MAX_BUNDLE = 32 * 1024 * 1024
MAX_ENTRY = MAX_BUNDLE + 8192
MAX_TOTAL = 512 * 1024 * 1024
MAX_ENTRIES = 1024
MAX_KEY = 16384
BUNDLE_FIELDS = {'format', 'tenant_id', 'evidence', 'audit', 'checkpoint', 'signature', 'trust'}
EVIDENCE_FIELDS = {'id', 'tenant_id', 'version', 'created_at', 'created_by', 'name',
                   'case_id', 'sha256', 'size', 'content_base64', 'legal_hold'}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def is_hash(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def number(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def string(value, maximum=200):
    return isinstance(value, str) and 0 < len(value) <= maximum and bool(value.strip())


def exact(obj, fields):
    require(isinstance(obj, dict) and set(obj) == fields, 'invalid_vault_document')


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z', value),
            'invalid_provenance')
    datetime.fromisoformat(value[:-1] + '+00:00')


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result

    def constant(_):
        raise ValueError('non-finite JSON number')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=constant)


def read_file(path, limit):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), 'invalid_vault_file')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        after = os.fstat(stream.fileno())
        require(stat.S_ISREG(after.st_mode) and (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino),
                'invalid_vault_file')
        raw = stream.read(limit+1)
    require(len(raw) <= limit, 'vault_limit')
    return raw


def validate_provenance(bundle, tenant):
    """Check the complete v2 export, acquisition actor, case link and held state.

    Audit binds the evidence body hash (including case, actor and legal_hold).
    The immediately following tenant audit record links it to the case.
    Retention hold history is validated as recorded, not queried from a live DB.
    """
    exact(bundle, BUNDLE_FIELDS)
    require(bundle['format'] == 'bastion-evidence-v2' and bundle['tenant_id'] == tenant
            and string(tenant), 'tenant_or_format_mismatch')
    result = verify(bundle)
    evidence = {obj['id']: obj for obj in bundle['evidence']}
    cases, audit_ids, holds = set(), set(), {}
    audit = bundle['audit']
    for i, entry in enumerate(audit):
        exact(entry, {'seq', 'body', 'prev_hash', 'hash'})
        require(number(entry['seq'], 1), 'invalid_provenance')
        body = entry['body']
        exact(body, {'id', 'tenant_id', 'actor', 'time', 'action', 'resource', 'details'})
        require(string(body['id']) and body['id'] not in audit_ids and string(body['actor'], 512),
                'invalid_provenance')
        audit_ids.add(body['id'])
        timestamp(body['time'])
        action, resource, details = body['action'], body['resource'], body['details']
        if action == 'case.created':
            require(string(resource) and resource not in cases, 'invalid_provenance')
            cases.add(resource)
        elif action == 'evidence.acquired':
            obj = evidence[resource]
            exact(obj, EVIDENCE_FIELDS)
            require(number(obj['version'], 1, 1) and obj['legal_hold'] is True,
                    'legal_hold_violation')
            require(string(obj['id']) and string(obj['name']) and obj['case_id'] in cases
                    and obj['created_by'] == body['actor'] and number(details['version'], 1, 1),
                    'invalid_provenance')
            timestamp(obj['created_at'])
            require(i+1 < len(audit), 'missing_case_link')
            link = audit[i+1]['body']
            require(link['action'] == 'case.evidence_linked' and link['resource'] == obj['case_id']
                    and link['actor'] == body['actor'] and number(link['details']['version'], 2)
                    and is_hash(link['details']['body_sha256']), 'missing_case_link')
        elif action == 'case.evidence_linked':
            require(i > 0 and audit[i-1]['body']['action'] == 'evidence.acquired',
                    'missing_custody')
        elif action.startswith('evidence.'):
            # No release, overwrite or deletion operation exists in this profile.
            require(False, 'legal_hold_violation')
        elif action in ('retention.hold_set', 'retention.hold_released'):
            exact(details, {'scope', 'resource', 'active', 'version', 'reason'})
            scope, subject = details['scope'], details['resource']
            require(scope in ('tenant', 'asset', 'event') and string(subject)
                    and (scope != 'tenant' or subject == '*')
                    and (scope != 'event' or (subject.isascii() and subject.isdecimal()
                         and len(subject) <= 19 and number(int(subject), 1) and str(int(subject)) == subject))
                    and resource == scope+':'+subject and string(details['reason'], 1000),
                    'invalid_hold_history')
            active = int(action == 'retention.hold_set')
            old_active, old_version = holds.get((scope, subject), (0, 0))
            require(number(details['active'], 0, 1) and details['active'] == active
                    and old_active != active and number(details['version'], 1)
                    and details['version'] == old_version+1, 'invalid_hold_history')
            holds[(scope, subject)] = active, details['version']
    return {'checkpoint': bundle['checkpoint'], 'audit_count': result['audit_count'],
            'evidence_count': result['evidence_count'],
            'retention_active_holds': sum(active for active, _ in holds.values()),
            'last_sequence': audit[-1]['seq'] if audit else 0,
            'last_hash': audit[-1]['hash'] if audit else ZERO}


def bundle_info(bundle, tenant):
    info = validate_provenance(bundle, tenant)
    raw = canonical(bundle).encode('utf-8')
    require(len(raw) <= MAX_BUNDLE, 'vault_limit')
    return info | {'bundle_sha256': sha(raw)}


def key_id(key):
    from cryptography.hazmat.primitives import serialization
    return sha(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def private_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.exceptions import UnsupportedAlgorithm
    require(os.name == 'nt' or stat.S_IMODE(Path(path).lstat().st_mode) & 0o077 == 0,
            'insecure_signing_key_permissions')
    try:
        key = load_pem_private_key(read_file(path, MAX_KEY), password=None)
    except UnsupportedAlgorithm:
        raise Problem(400, 'invalid_signing_key', 'Требуется Ed25519 PEM') from None
    require(isinstance(key, Ed25519PrivateKey), 'invalid_signing_key')
    return key


def public_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import UnsupportedAlgorithm
    try:
        key = load_pem_public_key(read_file(path, MAX_KEY))
    except UnsupportedAlgorithm:
        raise Problem(400, 'invalid_trust_key', 'Требуется Ed25519 PEM') from None
    require(isinstance(key, Ed25519PublicKey), 'invalid_trust_key')
    return key


def signed_bytes(manifest):
    return DOMAIN + canonical(manifest).encode('utf-8')


def signature_bytes(value):
    require(isinstance(value, str) and len(value) == 88, 'invalid_signature')
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == 64 and base64.b64encode(raw).decode('ascii') == value, 'invalid_signature')
    return raw


def make_entry(bundle, tenant, key, ordinal, previous, info):
    manifest = {'format': FORMAT, 'tenant_id': tenant, 'ordinal': ordinal,
                'previous_receipt': previous, 'key_id': key_id(key.public_key()),
                'signed_at': utc(), **info}
    return {'manifest': manifest, 'signature': base64.b64encode(key.sign(signed_bytes(manifest))).decode('ascii'),
            'bundle': bundle}


def receipt(entry):
    # Covers the complete signed metadata and signature; metadata covers bundle bytes.
    return digest({'manifest': entry['manifest'], 'signature': entry['signature']})


def verify_entry(entry, tenant, key, ordinal, previous):
    from cryptography.exceptions import InvalidSignature
    exact(entry, {'manifest', 'signature', 'bundle'})
    manifest = entry['manifest']
    fields = {'format', 'tenant_id', 'ordinal', 'previous_receipt', 'key_id', 'signed_at',
              'checkpoint', 'audit_count', 'evidence_count', 'retention_active_holds',
              'last_sequence', 'last_hash', 'bundle_sha256'}
    exact(manifest, fields)
    require(manifest['format'] == FORMAT and manifest['tenant_id'] == tenant
            and number(manifest['ordinal'], 1, MAX_ENTRIES) and manifest['ordinal'] == ordinal
            and manifest['previous_receipt'] == previous, 'vault_chain_mismatch')
    require(is_hash(manifest['key_id']) and hmac.compare_digest(key_id(key), manifest['key_id']), 'untrusted_key')
    timestamp(manifest['signed_at'])
    try:
        key.verify(signature_bytes(entry['signature']), signed_bytes(manifest))
    except InvalidSignature:
        raise Problem(400, 'invalid_signature', 'Подпись checkpoint не прошла проверку') from None
    info = bundle_info(entry['bundle'], tenant)
    # Canonical equality also rejects bool masquerading as integer.
    require(canonical(info) == canonical({field: manifest[field] for field in info}),
            'signed_checkpoint_mismatch')
    return manifest


def extends(bundle, info, previous):
    if previous is None:
        return
    require(info['audit_count'] > previous['audit_count']
            and evidence_checkpoint(bundle['tenant_id'], bundle['audit'][:previous['audit_count']])
            == previous['checkpoint'], 'history_fork_or_rollback')


def vault_paths(root):
    root = Path(root)
    require(stat.S_ISDIR(root.lstat().st_mode), 'invalid_vault_directory')
    paths = []
    with os.scandir(root) as files:
        for count, item in enumerate(files, 1):
            require(count <= 2*MAX_ENTRIES, 'vault_limit')
            if re.fullmatch(r'\.pending-[A-Za-z0-9_]+', item.name):
                # An interrupted pre-publication temp file is not a committed entry.
                require(item.is_file(follow_symlinks=False), 'invalid_vault_file')
                continue
            require(re.fullmatch(r'[0-9]{8}\.json', item.name) is not None
                    and item.is_file(follow_symlinks=False), 'invalid_vault_file')
            paths.append(Path(item.path))
            require(len(paths) <= MAX_ENTRIES, 'vault_limit')
    paths.sort()
    for i, path in enumerate(paths, 1):
        require(path.name == f'{i:08d}.json', 'vault_chain_mismatch')
    return root, paths


def scan(root, tenant, key, expected_head, *, allow_empty=False, recover_bundle=None):
    require(string(tenant) and is_hash(expected_head), 'invalid_trust_anchor')
    root, paths = vault_paths(root)
    previous, manifest, total = ZERO, None, 0
    before_last = ZERO
    for ordinal, path in enumerate(paths, 1):
        raw = read_file(path, min(MAX_ENTRY, MAX_TOTAL-total))
        total += len(raw)
        entry = strict_json(raw)
        require(raw == canonical(entry).encode('utf-8'), 'noncanonical_vault_entry')
        current = verify_entry(entry, tenant, key, ordinal, previous)
        extends(entry['bundle'], current, manifest)
        before_last = previous
        previous, manifest = receipt(entry), current
    require(vault_paths(root)[1] == paths, 'vault_changed_during_read')
    if recover_bundle is not None:
        # Only recover an ambiguous final commit, not arbitrary undisclosed tails.
        require(is_hash(recover_bundle) and manifest is not None
                and hmac.compare_digest(before_last, expected_head)
                and hmac.compare_digest(manifest['bundle_sha256'], recover_bundle),
                'vault_recovery_mismatch')
    else:
        require(hmac.compare_digest(previous, expected_head), 'vault_head_mismatch')
    require(manifest is not None or allow_empty, 'empty_vault')
    return root, manifest, previous, total


def publish(root, ordinal, raw):
    """Commit a complete fsynced file without overwriting even under racing writers.

    Same-directory hard link publication is atomic on supported local filesystems.
    No fallback to a partially visible write or replace.
    """
    target = root / f'{ordinal:08d}.json'
    fd, pending = tempfile.mkstemp(prefix='.pending-', dir=root)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            if os.name != 'nt':
                os.fchmod(stream.fileno(), 0o400)
                os.fsync(stream.fileno())
        try:
            os.link(pending, target)
        except FileExistsError:
            raise Problem(409, 'vault_write_conflict', 'Checkpoint уже опубликован; сверяйте доверенный head') from None
        if os.name != 'nt':
            directory = os.open(root, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        # A crash can leave a pending file; it never counts as an entry.
        if os.path.exists(pending):
            os.unlink(pending)


def result(manifest, head, *, duplicate=False):
    return {'valid': True, 'head': head, 'checkpoint': manifest['checkpoint'],
            'bundle_sha256': manifest['bundle_sha256'],
            'tenant_id': manifest['tenant_id'], 'key_id': manifest['key_id'],
            'ordinal': manifest['ordinal'], 'last_sequence': manifest['last_sequence'],
            'audit_count': manifest['audit_count'], 'evidence_count': manifest['evidence_count'],
            'retention_active_holds': manifest['retention_active_holds'],
            'evidence_legal_hold': True, 'duplicate': duplicate,
            'trust': 'pinned-ed25519-vault-head', 'trusted_timestamp': False, 'physical_worm': False}


def inspect_bundle(bundle_path, tenant):
    info = bundle_info(strict_json(read_file(bundle_path, MAX_BUNDLE)), tenant)
    return {'valid': True, 'tenant_id': tenant, **info, 'trust': 'unanchored-source',
            'evidence_legal_hold': True}


def seal(root, bundle_path, tenant, key_path, previous_head, expected_bundle):
    key = private_key(key_path)
    root, previous, head, total = scan(root, tenant, key.public_key(), previous_head, allow_empty=True)
    bundle = strict_json(read_file(bundle_path, MAX_BUNDLE))
    info = bundle_info(bundle, tenant)
    require(is_hash(expected_bundle) and hmac.compare_digest(info['bundle_sha256'], expected_bundle),
            'source_bundle_mismatch')
    if previous and info['bundle_sha256'] == previous['bundle_sha256']:
        return result(previous, head, duplicate=True)
    extends(bundle, info, previous)
    ordinal = previous['ordinal']+1 if previous else 1
    require(ordinal <= MAX_ENTRIES, 'vault_limit')
    entry = make_entry(bundle, tenant, key, ordinal, head, info)
    raw = canonical(entry).encode('utf-8')
    require(len(raw) <= MAX_ENTRY and total+len(raw) <= MAX_TOTAL, 'vault_limit')
    new_head = receipt(entry)
    publish(root, ordinal, raw)
    # Re-open persisted entry, verifying signed data before reporting the new head.
    _, manifest, verified_head, _ = scan(root, tenant, key.public_key(), new_head)
    return result(manifest, verified_head)


def verify_vault(root, tenant, key_path, expected_head):
    _, manifest, head, _ = scan(root, tenant, public_key(key_path), expected_head)
    return result(manifest, head)


def recover_vault(root, tenant, key_path, previous_head, expected_bundle):
    _, manifest, head, _ = scan(root, tenant, public_key(key_path), previous_head,
                                recover_bundle=expected_bundle)
    return result(manifest, head) | {'recovered': True}


def cli(args):
    """Independent entry point. No Store, database, network or server credentials."""
    try:
        if args.operation == 'inspect':
            require(args.bundle and args.vault is None and args.private_key is None
                    and args.public_key is None and args.previous is None and args.head is None
                    and args.bundle_sha256 is None, 'invalid_arguments')
            return inspect_bundle(args.bundle, args.tenant)
        require(args.vault, 'invalid_arguments')
        if args.operation == 'seal':
            require(args.bundle and args.private_key and args.previous is not None
                    and args.public_key is None and args.head is None and args.bundle_sha256 is not None, 'invalid_arguments')
            return seal(args.vault, args.bundle, args.tenant, args.private_key, args.previous,
                        args.bundle_sha256)
        if args.operation == 'recover':
            require(args.public_key and args.previous is not None and args.bundle_sha256 is not None
                    and args.bundle is None and args.private_key is None and args.head is None, 'invalid_arguments')
            return recover_vault(args.vault, args.tenant, args.public_key, args.previous, args.bundle_sha256)
        require(args.public_key and args.head is not None and args.bundle is None
                and args.private_key is None and args.previous is None and args.bundle_sha256 is None,
                'invalid_arguments')
        return verify_vault(args.vault, args.tenant, args.public_key, args.head)
    except Problem:
        raise
    except ImportError:
        raise Problem(400, 'crypto_unavailable', 'Установите requirements-oidc.txt') from None
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        raise Problem(400, 'invalid_vault_document', 'Хранилище, ключ или документ не прошли проверку') from None
