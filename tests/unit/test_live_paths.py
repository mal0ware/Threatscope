"""Tailing a file that is still being written, and SSE clients that leave."""

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.collectors.file_tailer import FileTailer
from agent.event_bus import EventBus
from api.routes.events import stream_events


class _Lines:
    """A parser that keeps what it was given and emits nothing."""

    def __init__(self) -> None:
        self.seen: list[str] = []

    def parse_line(self, line: str) -> None:
        self.seen.append(line)


def _tail(tmp_path: Path) -> tuple[Path, FileTailer, _Lines]:
    log = tmp_path / "auth.log"
    log.write_bytes(b"")
    tailer, parser = FileTailer(EventBus()), _Lines()
    tailer.add_source(log, parser)
    return log, tailer, parser


def _append(log: Path, data: bytes) -> None:
    with log.open("ab") as handle:
        handle.write(data)


@pytest.mark.asyncio
async def test_half_written_line_waits_for_its_newline(tmp_path: Path) -> None:
    log, tailer, parser = _tail(tmp_path)
    _append(log, b"first\nFailed password for ro")
    await tailer._read_all_sources()
    assert parser.seen == ["first"]
    _append(log, b"ot\r\n")
    await tailer._read_all_sources()
    assert parser.seen == ["first", "Failed password for root"]


@pytest.mark.asyncio
async def test_truncated_file_is_read_from_the_start(tmp_path: Path) -> None:
    log, tailer, parser = _tail(tmp_path)
    _append(log, b"a long line before rotation\n")
    await tailer._read_all_sources()
    log.write_bytes(b"after\n")
    await tailer._read_all_sources()
    assert parser.seen == ["a long line before rotation", "after"]


@pytest.mark.asyncio
async def test_cancelled_sse_client_is_unsubscribed() -> None:
    bus = EventBus()
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(event_bus=bus)))
    response = await stream_events(request)  # type: ignore[arg-type]
    reader = asyncio.ensure_future(anext(response.body_iterator))
    await asyncio.sleep(0)
    assert bus.subscriber_count == 1
    reader.cancel()
    await asyncio.gather(reader, return_exceptions=True)
    assert bus.subscriber_count == 0
