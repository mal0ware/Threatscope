"""SQLite + FTS5 database initialization and connection management."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

__all__ = ["DatabaseManager"]

logger = logging.getLogger(__name__)

_SCHEMA = """\
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('auth', 'syslog', 'network', 'dns', 'web')),
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'low', 'medium', 'high', 'critical')),
    source_ip TEXT,
    dest_ip TEXT,
    dest_port INTEGER CHECK(dest_port IS NULL OR (dest_port >= 0 AND dest_port <= 65535)),
    raw_message TEXT NOT NULL,
    anomaly_score REAL DEFAULT 0.0 CHECK(anomaly_score >= 0.0 AND anomaly_score <= 1.0),
    metadata TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);

CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    raw_message,
    content=events,
    content_rowid=id
);

-- fts5 external-content tables are NOT populated automatically: without
-- these triggers the index stays empty and every MATCH returns nothing.
CREATE TRIGGER IF NOT EXISTS events_fts_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, raw_message) VALUES (new.id, new.raw_message);
END;
CREATE TRIGGER IF NOT EXISTS events_fts_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, raw_message)
    VALUES ('delete', old.id, old.raw_message);
END;
CREATE TRIGGER IF NOT EXISTS events_fts_au AFTER UPDATE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, raw_message)
    VALUES ('delete', old.id, old.raw_message);
    INSERT INTO events_fts(rowid, raw_message) VALUES (new.id, new.raw_message);
END;

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_cluster TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'low', 'medium', 'high', 'critical')),
    narrative TEXT,
    acknowledged INTEGER DEFAULT 0 CHECK(acknowledged IN (0, 1)),
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_acknowledged ON alerts(acknowledged);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    condition_json TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'low', 'medium', 'high', 'critical')),
    enabled INTEGER DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
);
"""


class DatabaseManager:
    """Manages SQLite database lifecycle and provides connection access.

    Uses WAL mode for concurrent read performance and enforces foreign keys.
    Thread-safe: each call to ``connect`` returns an independent connection.
    """

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path

    def initialize(self) -> None:
        """Create database file, apply schema, and configure pragmas."""
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            self._allow_web_source(conn)
            conn.executescript(_SCHEMA)
            self._sync_fts_index(conn)
        logger.info("Database initialized at %s", self._db_path)

    @staticmethod
    def _allow_web_source(conn: sqlite3.Connection) -> None:
        """Older databases refuse ``source = 'web'``. SQLite can't alter a CHECK,
        so the events table is copied into a new one, all in one transaction."""
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'events'"
        ).fetchone()
        if row is None or "'web'" in row["sql"]:
            return
        logger.info("Updating the events table to accept web events")
        # Triggers and indexes keep their names through a rename: drop them so
        # the schema makes them again on the new table.
        drop = "".join(f"DROP TRIGGER IF EXISTS events_fts_{t};" for t in ("ai", "ad", "au"))
        drop += "".join(
            f"DROP INDEX IF EXISTS idx_events_{c};"
            for c in ("timestamp", "severity", "source_ip", "source", "event_type")
        )
        conn.executescript(
            f"BEGIN; {drop} ALTER TABLE events RENAME TO events_old; {_SCHEMA}"  # noqa: S608 - constants
            "INSERT INTO events SELECT * FROM events_old; DROP TABLE events_old;"
            "INSERT INTO events_fts(events_fts) VALUES ('rebuild'); COMMIT;"
        )

    @staticmethod
    def _sync_fts_index(conn: sqlite3.Connection) -> None:
        """Rebuild the FTS index if it has drifted from the events table.

        Databases created before the fts sync triggers existed have rows in
        ``events`` that were never indexed. A rebuild is O(events), so only
        do it when the row counts disagree.

        Note: ``COUNT(*)`` on an external-content fts5 table is answered
        from the *content* table, so it always agrees with ``events`` even
        when the index is empty. The ``events_fts_docsize`` shadow table
        holds one row per actually-indexed document, which is the signal
        we need.
        """
        row = conn.execute(
            "SELECT (SELECT COUNT(*) FROM events) AS events_count, "
            "(SELECT COUNT(*) FROM events_fts_docsize) AS fts_count"
        ).fetchone()
        if row["events_count"] != row["fts_count"]:
            logger.info(
                "FTS index out of sync (%d events vs %d indexed), rebuilding",
                row["events_count"],
                row["fts_count"],
            )
            conn.execute("INSERT INTO events_fts(events_fts) VALUES ('rebuild')")

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        """Yield a configured SQLite connection with automatic cleanup."""
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
