"""Bounded reference resolution for tenant-scoped read snapshots."""
import json

READ_WINDOW = 128
# Each link is resolved using the SAME tenant; missing/foreign references deny access.
REFERENCE_PATHS = {
    'events': [('asset_id', 'assets')],
    'alerts': [('asset_id', 'assets')],
    'findings': [('asset_id', 'assets')],
    'cases': [('alert_id', 'alerts'), ('asset_id', 'assets')],
    'responses': [('case_id', 'cases'), ('alert_id', 'alerts'), ('asset_id', 'assets')],
    'evidence': [('case_id', 'cases'), ('alert_id', 'alerts'), ('asset_id', 'assets')],
}


def reference_window(db, tenant, kind, objects):
    """At most one indexed lookup per link, no cache outside the current window."""
    references = {}
    for field, target in REFERENCE_PATHS.get(kind, ()):
        ids = sorted({obj[field] for obj in objects if isinstance(obj.get(field), str)})
        found = {}
        if ids:
            placeholders = ','.join('?' for _ in ids)
            for row in db.execute('SELECT id,body FROM objects WHERE tenant=? AND kind=? AND id IN ('
                                  +placeholders+')', (tenant, target, *ids)):
                found[row['id']] = json.loads(row['body'])
        references[target] = found
        objects = found.values()

    def lookup(target, object_id):
        return references.get(target, {}).get(object_id) if isinstance(object_id, str) else None

    return lookup
