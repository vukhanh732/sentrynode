"""Follows a log that rotates, and never moves on until events are delivered.

A small state file remembers how far each log file has been read. Files are
recognised by a hash of their first line, not their name, so nothing is lost
or re-read when Cowrie renames yesterday's file or the logs are copied over.
"""
import asyncio
import hashlib
import json
import logging
import os
from glob import escape, glob
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

MAX_LINES = 500
MAX_READ = 1024 * 1024


class DurableTailer:
    def __init__(
        self,
        path: str,
        state_path: str,
        parse: Callable[[bytes], Optional[dict]],
        deliver: Callable[[List[dict]], Awaitable[bool]],
        logger: logging.Logger,
        pause: float = 3.1,  # keeps us under the API's 20 requests a minute
    ):
        self.path, self.state_path = path, state_path
        self.parse, self.deliver = parse, deliver
        self.logger, self.pause = logger, pause
        self.offsets: Dict[str, int] = self._load()
        self._running = False

    def _load(self) -> Dict[str, int]:
        try:
            with open(self.state_path, encoding="utf-8") as f:
                return {str(k): int(v) for k, v in json.load(f).items()}
        except FileNotFoundError:
            return {}
        except (ValueError, AttributeError, TypeError):
            # Safe to start again: the API drops events it already has.
            self.logger.warning("State file unreadable; reading the logs from the start")
            return {}

    def _save(self) -> None:
        temporary = self.state_path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as f:
            json.dump(self.offsets, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, self.state_path)

    def _files(self) -> List[str]:
        """Oldest first: dated files such as cowrie.json.2026-12-26, then today's."""
        return sorted(glob(escape(self.path) + ".*")) + [self.path]

    def _read(self, path: str) -> Optional[Tuple[str, int, List[bytes]]]:
        try:
            with open(path, "rb") as f:
                first = f.readline(MAX_READ)
                if not first.endswith(b"\n") and len(first) < MAX_READ:
                    return None  # empty, or the first line is still being written
                key = hashlib.sha256(first).hexdigest()
                offset = self.offsets.get(key, 0)
                f.seek(0, os.SEEK_END)
                if f.tell() < offset:
                    offset = 0  # the file was cut short
                f.seek(offset)
                chunk = f.read(MAX_READ)
        except FileNotFoundError:
            return None
        lines = [part + b"\n" for part in chunk.split(b"\n")]
        lines[-1] = lines[-1][:-1]  # the last part has no newline of its own
        if not lines[-1]:
            lines.pop()
        if lines and not lines[-1].endswith(b"\n") and (len(lines) > 1 or len(chunk) < MAX_READ):
            lines.pop()  # half-written: leave it for next time
        lines = lines[:MAX_LINES]
        return key, offset + sum(map(len, lines)), lines

    async def poll(self) -> bool:
        """Deliver one batch. Returns True if there may be more to read."""
        for path in self._files():
            batch = self._read(path)
            if not batch or not batch[2]:
                continue
            key, offset, lines = batch
            events = [event for event in map(self.parse, lines) if event]
            if events and not await self.deliver(events):
                self.logger.error("Delivery failed; will send the same events again")
                return False
            self.offsets[key] = offset
            self._save()
            return True
        return False

    async def start(self) -> None:
        self._running = True
        self.logger.info("Following %s", self.path)
        while self._running:
            try:
                await self.poll()
            except Exception as error:
                self.logger.error("Problem following %s: %s", self.path, error)
            await asyncio.sleep(self.pause)

    def stop(self) -> None:
        self._running = False


def make_deliver(shipper, logger) -> Callable[[List[dict]], Awaitable[bool]]:
    """Send a batch. If the API calls it invalid, find and skip only the bad event.

    Without this, one odd event could block every later one.
    """

    async def deliver(events: List[dict]) -> bool:
        if await shipper.send_events(events):
            return True
        if shipper.last_status not in (400, 413, 422):
            return False
        if len(events) == 1:
            logger.error("API rejected event %s; skipping it", events[0].get("eventid"))
            return True
        middle = len(events) // 2
        return await deliver(events[:middle]) and await deliver(events[middle:])

    return deliver
