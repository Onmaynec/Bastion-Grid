"""Immutable built-in event schema registry; no executable or remote schemas."""
import re
from .core import canonical, exact_fields, require, text_field

FIELDS = ('event_id', 'source_id', 'asset_id', 'event_time', 'attributes', 'schema_version')
EVENT_TYPE = r'^[a-z][a-z0-9_.-]{0,63}$'


def schema(version):
    require(type(version) is int and version in (1, 2), 'unsupported_schema',
            'Неизвестная версия схемы события', 422)
    attrs = {'type': 'object', 'maxProperties': 32}
    if version == 2:
        attrs.update(required=['event_type'], properties={'event_type': {'type': 'string', 'pattern': EVENT_TYPE}})
    return {'type': 'object', 'additionalProperties': False, 'required': list(FIELDS),
            'properties': {**{k: {'type': 'string', 'minLength': 1, 'maxLength': 200}
                              for k in FIELDS[:4]}, 'attributes': attrs, 'schema_version': {'const': version}}}


def registry():
    return {'schemas': [{'version': n, 'schema': schema(n), 'max_bytes': 16384} for n in (1, 2)]}


def validate(event):
    exact_fields(event, FIELDS, FIELDS)
    for key in FIELDS[:4]:
        text_field(event, key)
        require(event[key] == event[key].strip(), message='Идентификаторы и время без краевых пробелов')
    version = event['schema_version']
    schema(version)
    attrs = event['attributes']
    require(isinstance(attrs, dict) and len(attrs) <= 32)
    if version == 2:
        name = attrs.get('event_type')
        require(isinstance(name, str) and re.fullmatch(EVENT_TYPE, name) is not None,
                'invalid_schema', 'Schema 2 требует нормализованный attributes.event_type', 422)
    try:
        size = len(canonical(event).encode())
    except (ValueError, TypeError, UnicodeError, RecursionError):
        require(False, 'invalid_schema', 'Некорректные JSON-данные', 422)
    require(size <= 16384, 'event_too_large', 'Событие больше 16 КиБ', 413)
    return size
