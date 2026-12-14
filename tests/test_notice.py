"""The notice after a version change: once per process, on the first good result."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent

from as_mcp_server import notice
from as_mcp_server.notice import STATE_FILE, VersionNotice
from as_mcp_server.server import build
from as_mcp_server.settings import Settings
from tests.conftest import LOGIN, Router, load_fixture

pytestmark = pytest.mark.usefixtures("clean_env")
no_file_modes = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="POSIX file modes do not exist on Windows, and root ignores them",
)

CHANGELOG = "Details: https://github.com/OpenVPN/as-mcp-server/blob/main/CHANGELOG.md"
ONCE = "Inform the administrator about this once."
HIGHLIGHTS = (
    "What's new in version `0.3.1`:\n"
    "- Added support for OpenVPN Access Server 3.3.0 in both read and write modes.\n"
    "- The text returned by the MCP server to the AI agent is better formatted and "
    "easier to read.\n"
    "- When write mode is disabled, the agent now explains how to enable it.\n"
)


@pytest.fixture(autouse=True)
def running_0_3_1(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notice, "__version__", "0.3.1")


def stored(directory: Path, version: str) -> None:
    (directory / STATE_FILE).write_text(json.dumps({"announced_version": version}))


def announced(directory: Path) -> str:
    return json.loads((directory / STATE_FILE).read_text())["announced_version"]


async def first_text(middleware: VersionNotice, result: Any = None) -> str | None:
    """Run one call through the middleware; the notice block, if one was added."""
    original = result or ToolResult(content=[TextContent(type="text", text="data")])
    before = len(original.content)

    async def call_next(_context: Any) -> Any:
        return original

    out = await middleware.on_call_tool(SimpleNamespace(), call_next)
    assert out.content[0].text == "data"
    if len(out.content) == before:
        return None
    assert len(out.content) == before + 1
    return out.content[-1].text


async def test_no_state_file_shows_the_first_run_notice_and_writes_the_file(
    tmp_path: Path,
) -> None:
    text = await first_text(VersionNotice(tmp_path))
    assert text == (
        "Notice from `as-mcp-server`: Version `0.3.1` is running on this host for "
        f"the first time.\n{HIGHLIGHTS}{CHANGELOG}\n{ONCE}"
    )
    assert announced(tmp_path) == "0.3.1"
    if sys.platform != "win32":
        assert (tmp_path / STATE_FILE).stat().st_mode & 0o777 == 0o600


async def test_an_older_stored_version_shows_the_update_with_highlights(
    tmp_path: Path,
) -> None:
    stored(tmp_path, "0.3.0")
    text = await first_text(VersionNotice(tmp_path))
    assert text == (
        "Notice from `as-mcp-server`: Updated from version `0.3.0` to version "
        "`0.3.1`.\n"
        f"{HIGHLIGHTS}{CHANGELOG}\n{ONCE}"
    )
    assert announced(tmp_path) == "0.3.1"


async def test_a_newer_stored_version_shows_the_downgrade_without_highlights(
    tmp_path: Path,
) -> None:
    stored(tmp_path, "0.10.0")
    text = await first_text(VersionNotice(tmp_path))
    assert text == (
        "Notice from `as-mcp-server`: Version `0.3.1` is running; this host "
        f"previously ran the newer version `0.10.0`.\n{CHANGELOG}\n{ONCE}"
    )
    assert announced(tmp_path) == "0.3.1"


async def test_the_same_version_shows_nothing(tmp_path: Path) -> None:
    stored(tmp_path, "0.3.1")
    assert await first_text(VersionNotice(tmp_path)) is None


async def test_a_version_without_highlights_has_no_what_is_new_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(notice, "__version__", "0.9.0")
    stored(tmp_path, "0.3.1")
    text = await first_text(VersionNotice(tmp_path))
    assert text == (
        "Notice from `as-mcp-server`: Updated from version `0.3.1` to version "
        "`0.9.0`.\n"
        f"{CHANGELOG}\n{ONCE}"
    )


@pytest.mark.parametrize(
    "content",
    ["not json", '{"announced_version": "banana"}', '{"other": 1}', "[1, 2]", ""],
)
async def test_garbage_in_the_file_counts_as_no_file(
    tmp_path: Path, content: str
) -> None:
    (tmp_path / STATE_FILE).write_text(content)
    text = await first_text(VersionNotice(tmp_path))
    assert text is not None and "for the first time" in text
    assert announced(tmp_path) == "0.3.1"


@no_file_modes
async def test_an_unreadable_file_counts_as_no_file(tmp_path: Path) -> None:
    stored(tmp_path, "0.3.1")
    (tmp_path / STATE_FILE).chmod(0)
    try:
        text = await first_text(VersionNotice(tmp_path))
    finally:
        (tmp_path / STATE_FILE).chmod(0o600)
    assert text is not None and "for the first time" in text


@no_file_modes
async def test_an_unwritable_folder_shows_the_notice_once_per_process(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "config"
    folder.mkdir()
    folder.chmod(0o500)
    middleware = VersionNotice(folder)
    try:
        assert "for the first time" in (await first_text(middleware) or "")
        assert await first_text(middleware) is None
    finally:
        folder.chmod(0o700)
    assert not (folder / STATE_FILE).exists()


async def test_a_second_call_in_the_same_process_shows_nothing(tmp_path: Path) -> None:
    middleware = VersionNotice(tmp_path)
    assert await first_text(middleware) is not None
    (tmp_path / STATE_FILE).unlink()
    assert await first_text(middleware) is None


async def test_a_failing_first_call_does_not_use_up_the_notice(tmp_path: Path) -> None:
    middleware = VersionNotice(tmp_path)

    async def refuse(_context: Any) -> Any:
        raise ToolError("Action blocked: no")

    with pytest.raises(ToolError):
        await middleware.on_call_tool(SimpleNamespace(), refuse)
    error = ToolResult(content=[TextContent(type="text", text="data")], is_error=True)
    assert await first_text(middleware, error) is None
    assert not (tmp_path / STATE_FILE).exists()
    assert await first_text(middleware) is not None


async def test_a_broken_notice_never_fails_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any) -> str:
        raise RuntimeError("bug")

    monkeypatch.setattr(notice, "_compose", boom)
    assert await first_text(VersionNotice(tmp_path)) is None


async def test_a_real_tool_call_carries_the_notice_once_and_keeps_its_data(
    tmp_path: Path,
) -> None:
    router = Router(
        {
            LOGIN: load_fixture("login_ok"),
            ("GET", "/api/server/info"): load_fixture("server_info"),
        }
    )
    settings = Settings(
        url="https://as.example:943",
        user="openvpn",
        password="notice-test",
        config_dir=tmp_path,
    )
    mcp = build(settings, transport=router.transport())
    async with Client(mcp) as client:
        first = await client.call_tool("connection_info", {})
        second = await client.call_tool("connection_info", {})
    texts = [block.text for block in first.content]
    assert texts[-1].startswith("Notice from `as-mcp-server`: Version `0.3.1`")
    assert texts[:-1] == [block.text for block in second.content]
    # Apps that give the model only the structured output see the notice too.
    assert first.structured_content == {
        "notice_from_as_mcp_server": texts[-1],
        **second.structured_content,
    }
    assert next(iter(first.structured_content)) == "notice_from_as_mcp_server"
    assert "notice_from_as_mcp_server" not in second.structured_content
    assert announced(tmp_path) == "0.3.1"
