"""Web events reach the database, old databases included, and bursts lose nothing."""
import asyncio
import sqlite3
from datetime import datetime

from agent.event_bus import EventBus
from agent.parsers.base import NormalizedEvent, Severity
from api.models import database
from api.models.database import DatabaseManager

_INSERT = ("INSERT INTO events (timestamp, source, event_type, severity, raw_message) "
           "VALUES ('2026-01-01T00:00:00', ?, 'x', 'info', ?)")


def _event(n: int) -> NormalizedEvent:
    return NormalizedEvent(timestamp=datetime(2026, 1, 1), source="web", event_type="http_request",
                           severity=Severity.INFO, raw_message=str(n))


def test_an_old_database_learns_to_take_web_events(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript(database._SCHEMA.replace(", 'web'", ""))
    old.execute(_INSERT, ("auth", "kept failure"))
    old.commit()
    old.close()
    db = DatabaseManager(path)
    db.initialize()
    db.initialize()  # running it again changes nothing
    with db.connect() as conn:
        conn.execute(_INSERT, ("web", "GET probe"))
        assert [r[0] for r in conn.execute("SELECT raw_message FROM events ORDER BY id")] == [
            "kept failure", "GET probe"]
        for word in ("failure", "probe"):
            hits = conn.execute("SELECT rowid FROM events_fts WHERE events_fts MATCH ?", (word,))
            assert len(hits.fetchall()) == 1


def test_search_accepts_the_web_source():
    from api.routes.events import _SOURCE_ALLOWED
    assert "web" in _SOURCE_ALLOWED


def test_a_burst_loses_nothing_for_a_lossless_reader():
    asyncio.run(_burst())


async def _burst():
    bus, got = EventBus(), []
    queue = await bus.subscribe("saver", lossless=True)

    async def save():
        while len(got) < 2500:
            got.append((await queue.get()).raw_message)

    reader = asyncio.create_task(save())
    for n in range(2500):  # published back to back, as the tailer does
        await bus.publish(_event(n))
    await asyncio.wait_for(reader, 5)
    assert got == [str(n) for n in range(2500)]


def test_a_slow_viewer_still_drops_instead_of_blocking():
    asyncio.run(_slow_viewer())


async def _slow_viewer():
    bus = EventBus()
    queue = await bus.subscribe("viewer")
    for n in range(2500):
        await asyncio.wait_for(bus.publish(_event(n)), 1)
    assert queue.qsize() == 1000 and queue.get_nowait().raw_message == "1500"
