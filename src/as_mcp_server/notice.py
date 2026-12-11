"""A notice from as-mcp-server itself after its version changed on this machine.

The first successful tool result of a process carries the notice, as one extra text
block and as the key `notice_from_as_mcp_server` of the structured output, when the
version in `state.json` (configuration directory, owner only) differs from the
running one. The block is our own text, not Access Server data, and says so. Nothing
here may fail a tool call: a broken state file counts as none, and a folder that
cannot be written means the notice comes once per process instead of once per
version.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from fastmcp.server.middleware import Middleware
from fastmcp.tools.base import ToolResult
from mcp.types import TextContent

from as_mcp_server import __version__
from as_mcp_server.texts import (
    NOTICE_DETAILS,
    NOTICE_DOWNGRADE,
    NOTICE_FIRST_RUN,
    NOTICE_HIGHLIGHTS,
    NOTICE_TELL_ONCE,
    NOTICE_UPDATED,
    NOTICE_WHAT_IS_NEW,
)

log = logging.getLogger(__name__)
STATE_FILE = "state.json"
NOTICE_KEY = "notice_from_as_mcp_server"
_VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")


def _parse(value: Any) -> tuple[int, ...] | None:
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        return None
    return tuple(int(part) for part in value.split("."))


def _read(path: Path) -> str | None:
    """The announced version, or None for a missing, unreadable or broken file."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    value = data.get("announced_version") if isinstance(data, dict) else None
    return value if _parse(value) is not None else None


def _compose(old: str | None, new: str) -> str | None:
    if old is None:
        lines = [NOTICE_FIRST_RUN.format(new=new)]
    elif (_parse(old) or ()) < (_parse(new) or ()):
        lines = [NOTICE_UPDATED.format(old=old, new=new)]
    elif _parse(old) == _parse(new):
        return None
    else:
        return "\n".join(
            [
                NOTICE_DOWNGRADE.format(old=old, new=new),
                NOTICE_DETAILS,
                NOTICE_TELL_ONCE,
            ]
        )
    highlights = NOTICE_HIGHLIGHTS.get(new, ())
    if highlights:
        lines.append(NOTICE_WHAT_IS_NEW.format(new=new))
        lines.extend(f"- {line}" for line in highlights)
    return "\n".join([*lines, NOTICE_DETAILS, NOTICE_TELL_ONCE])


def _write(path: Path, version: str) -> None:
    temporary = path.with_name(f"{STATE_FILE}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        descriptor = os.open(temporary, flags, 0o600)
        try:
            os.write(descriptor, json.dumps({"announced_version": version}).encode())
        finally:
            os.close(descriptor)
        os.replace(temporary, path)
    except OSError as exc:
        log.warning("Cannot write %s: %s", path, exc)


class VersionNotice(Middleware):
    """Adds the notice to the first successful tool result of the process.

    A middleware, not a tool change: the notice is one extra content block and one
    extra key in the structured output, which every output schema allows.
    """

    enabled = True  # the tests of other features turn it off

    def __init__(self, config_dir: Path) -> None:
        self.path = Path(config_dir) / STATE_FILE
        self._done = False

    async def on_call_tool(self, context: Any, call_next: Any) -> Any:
        result = await call_next(context)
        if not self.enabled or self._done:
            return result
        if not isinstance(result, ToolResult) or result.is_error:
            return result
        self._done = True
        try:
            text = _compose(_read(self.path), __version__)
            if text is not None:
                result.content = [
                    *result.content,
                    TextContent(type="text", text=text),
                ]
                # Some apps give the model only the structured part of a result.
                if isinstance(result.structured_content, dict):
                    result.structured_content = {
                        NOTICE_KEY: text,
                        **result.structured_content,
                    }
                _write(self.path, __version__)
        except Exception:
            log.exception("The version notice failed; the tool result is unchanged.")
        return result
