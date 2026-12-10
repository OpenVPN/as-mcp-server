"""One writer at a time per Access Server.

An app may start several as-mcp-server processes, one per agent session or per
subagent, and an asyncio lock only orders the calls inside one process. The file
lock orders the processes of this computer that share the settings folder. The
operating system lets go of it when a process ends, also when it is killed.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import os
import sys
import time
from collections.abc import AsyncIterator
from pathlib import Path

WAIT = 60.0
_POLL = 0.05


class LockBusy(Exception):
    """Another process held the lock for the whole wait."""


class WriteLock:
    def __init__(self, folder: Path, *, wait: float = WAIT) -> None:
        self.folder = folder
        self.wait = wait
        self._local = asyncio.Lock()

    def path(self, url: str) -> Path:
        key = hashlib.sha256(url.rstrip("/").casefold().encode()).hexdigest()[:16]
        return self.folder / f"write-{key}.lock"

    @contextlib.asynccontextmanager
    async def hold(self, url: str) -> AsyncIterator[None]:
        async with self._local:
            self.folder.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path(url), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                deadline = time.monotonic() + self.wait
                while not _try_lock(fd):
                    if time.monotonic() >= deadline:
                        raise LockBusy
                    await asyncio.sleep(_POLL)
                try:
                    yield
                finally:
                    _unlock(fd)
            finally:
                os.close(fd)


if sys.platform == "win32":
    import msvcrt

    _BUSY = {errno.EACCES, getattr(errno, "EDEADLOCK", errno.EDEADLK)}

    def _try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in _BUSY:
                return False
            raise
        return True

    def _unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)
