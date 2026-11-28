"""Create a verified SQLite snapshot without overwriting an existing file."""
import os
import sqlite3
from contextlib import closing
from pathlib import Path


def snapshot(source, destination):
    destination = Path(destination)
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(destination)) as target:
            source.backup(target)
            if target.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise sqlite3.DatabaseError('SQLite snapshot failed integrity check')
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def backup_file(source, destination):
    source = Path(source).resolve(strict=True)
    # Opening an existing database read-only avoids an implicit upgrade or empty database.
    with closing(sqlite3.connect(source.as_uri()+'?mode=ro', uri=True)) as db:
        snapshot(db, destination)
