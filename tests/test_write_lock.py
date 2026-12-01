from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

import pytest

from as_mcp_server.write_lock import LockBusy, WriteLock

URL = "https://as.example:943"
# Another as-mcp-server process: it takes the lock, says so, and lets go when its
# stdin closes.
CHILD = """
import asyncio, sys
from pathlib import Path
from as_mcp_server.write_lock import WriteLock

async def main():
    async with WriteLock(Path(sys.argv[1])).hold(sys.argv[2]):
        print("held", flush=True)
        await asyncio.to_thread(sys.stdin.readline)

asyncio.run(main())
"""


async def hold(folder: Path, url: str = URL, *, wait: float) -> None:
    async with WriteLock(folder, wait=wait).hold(url):
        pass


def other_process(folder: Path) -> subprocess.Popen[str]:
    child = subprocess.Popen(
        [sys.executable, "-c", CHILD, str(folder), URL],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert child.stdout is not None
    line = child.stdout.readline()
    assert line.strip() == "held", child.stderr.read() if child.stderr else line
    return child


async def test_a_second_holder_waits_until_the_first_lets_go(tmp_path: Path) -> None:
    order: list[str] = []

    async def second() -> None:
        async with WriteLock(tmp_path, wait=5).hold(URL):
            order.append("second")

    async with WriteLock(tmp_path).hold(URL):
        task = asyncio.create_task(second())
        await asyncio.sleep(0.2)
        order.append("first done")
    await task
    assert order == ["first done", "second"]


async def test_a_holder_that_does_not_let_go_in_time_is_reported(
    tmp_path: Path,
) -> None:
    async with WriteLock(tmp_path).hold(URL):
        with pytest.raises(LockBusy):
            await hold(tmp_path, wait=0.1)


async def test_two_servers_do_not_wait_for_each_other(tmp_path: Path) -> None:
    async with WriteLock(tmp_path).hold(URL):
        await hold(tmp_path, "https://other.example:943", wait=0)


async def test_the_url_is_one_server_whatever_its_case_and_last_slash(
    tmp_path: Path,
) -> None:
    async with WriteLock(tmp_path).hold(URL):
        with pytest.raises(LockBusy):
            await hold(tmp_path, "HTTPS://AS.example:943/", wait=0)


async def test_calls_of_one_process_take_turns_without_a_time_limit(
    tmp_path: Path,
) -> None:
    lock = WriteLock(tmp_path, wait=0)
    inside: list[int] = []
    most = 0

    async def write() -> None:
        nonlocal most
        async with lock.hold(URL):
            inside.append(1)
            most = max(most, len(inside))
            await asyncio.sleep(0.05)
            inside.pop()

    await asyncio.gather(*(write() for _ in range(3)))
    assert most == 1


def test_another_process_holding_the_lock_makes_this_one_wait(tmp_path: Path) -> None:
    child = other_process(tmp_path)
    try:
        with pytest.raises(LockBusy):
            asyncio.run(hold(tmp_path, wait=0.2))
        assert child.stdin is not None
        child.stdin.close()
        asyncio.run(hold(tmp_path, wait=10))
    finally:
        child.kill()
        child.wait()


def test_the_lock_of_a_process_that_died_is_free(tmp_path: Path) -> None:
    child = other_process(tmp_path)
    child.kill()
    child.wait()
    asyncio.run(hold(tmp_path, wait=5))
