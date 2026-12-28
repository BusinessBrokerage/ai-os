"""Candidate canonical A2UI evidence store; FTS5 is a rebuildable projection.

No network, vector extension loading, production database or trust promotion.
Caller must provide trust from a verified upstream boundary, not wire content.
"""
import sqlite3

TRUST = frozenset({'TAINTED_EXTERNAL', 'TAINT_SECRET_READ', 'TRUSTED_LOCAL'})


def connect(path):
    db = sqlite3.connect(path, timeout=5)
    try:
        if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
            raise RuntimeError('WAL unavailable')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA foreign_keys=ON')
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, source TEXT NOT NULL, trust TEXT NOT NULL
                CHECK(trust IN ('TAINTED_EXTERNAL','TAINT_SECRET_READ','TRUSTED_LOCAL')),
                content TEXT NOT NULL)""")
        return db
    except Exception:
        db.close()
        raise


def append_event(db, source, trust, content):
    if trust not in TRUST or not isinstance(source, str) or not source or not isinstance(content, str):
        raise ValueError('invalid evidence')
    with db:
        return db.execute('INSERT INTO events(source, trust, content) VALUES (?,?,?)', (source, trust, content)).lastrowid


def rebuild_fts(db):
    with db:
        db.execute('CREATE VIRTUAL TABLE IF NOT EXISTS event_search USING fts5(content)')
        db.execute('DELETE FROM event_search')
        db.execute("INSERT INTO event_search(rowid, content) SELECT id, content FROM events WHERE trust != 'TAINT_SECRET_READ'")


def search(db, query):
    return db.execute('SELECT e.id,e.source,e.trust,e.content FROM event_search s JOIN events e ON e.id=s.rowid WHERE event_search MATCH ? ORDER BY e.id', (query,)).fetchall()
