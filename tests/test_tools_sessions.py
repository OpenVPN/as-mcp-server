"""block_user and disconnect_vpn_sessions against an Access Server kept in memory,
including its habit of listing a session for a few seconds after it ended."""

from __future__ import annotations

import json
import logging
import re
import stat
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult
from fastmcp.exceptions import ToolError

from as_mcp_server import approval, tools_sessions
from as_mcp_server.guards import Effect
from as_mcp_server.outputs import DELIVERY_REMINDER
from as_mcp_server.preview import clean
from as_mcp_server.server import build
from as_mcp_server.settings import Settings
from as_mcp_server.texts import (
    CLIENT_REASON,
    DEFAULT_REASON,
    MSG_CANCELLED,
    MSG_CHANGED,
    MSG_LOCKOUT,
    MSG_NO_SUCH_NODE,
    MSG_NODE_DOWN,
    MSG_NODE_NEEDED,
    MSG_NOT_DISCONNECTED,
    NOTE_NO_SESSION,
)
from as_mcp_server.tools_sessions import (
    MSG_EMPTY_REPORT,
    MSG_STILL_CONNECTED,
    NOTE_DOWNLOAD_LINK,
    Session,
    disconnect,
    not_disconnected,
    sessions_of,
)
from as_mcp_server.writes import NOTE_LIVE
from tests.conftest import LOGIN, MODES, Router, body_of, call_tool
from tests.conftest import load_fixture as fixture
from tests.test_effective import own as own_value
from tests.test_effective import record, state
from tests.test_writes import users_route

pytestmark = pytest.mark.usefixtures("clean_env")

SERVER_INFO = ("GET", "/api/server/info")
USERS = ("POST", "/api/users/list")
GROUPS = ("POST", "/api/groups/list")
STATUS = ("GET", "/api/vpn/status")
SET = ("POST", "/api/userprop/set")
DISCONNECT = ("POST", "/api/vpn/client/disconnect")
MISSING = {"reason": "Some of the clients are missing"}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch):
    approval._issued.clear()
    monkeypatch.setattr(tools_sessions, "POLL_SECONDS", 0)
    monkeypatch.setattr(tools_sessions, "SETTLE_POLLS", 4)
    yield
    approval._issued.clear()


def session(username: str, daemon: str = "openvpn_1", client_id: int = 0) -> dict:
    return {
        "daemon_id": daemon,
        "client_id": client_id,
        "username": username,
        "common_name": f"{username}_AUTOLOGIN",
        "connected_since": f"2026-11-14T10:00:0{client_id}Z",
        "bytes_received": 4001,
        "bytes_sent": 3077,
        "real_address": "172.21.0.5:38402",
    }


def short(username: str, daemon: str = "openvpn_1", client_id: int = 0) -> dict:
    return {"daemon_id": daemon, "client_id": client_id, "username": username}


class FakeServer:
    """Users with a deny flag and VPN sessions. A disconnected session stays in the
    status for `lag` more reads, and a disconnect for a listed-but-gone session
    answers 404, as measured on the real servers."""

    def __init__(self, tmp_path: Path, *, mode: str = "prompt", user: str = "openvpn"):
        self.tmp_path = tmp_path
        self.users = [
            record("openvpn", admin=own_value(True)),
            record("alice"),
            record("bob"),
            record("Bob"),
            record("carol", deny=own_value(True)),
        ]
        self.groups = [record("staff")]
        self.sessions = [
            session("alice", "openvpn_1", 0),
            session("alice", "openvpn_2", 1),
            session("bob", "openvpn_1", 2),
            session("openvpn", "openvpn_3", 0),
        ]
        self.lag = 0
        self.ending: list[tuple[dict, int]] = []  # (session, status reads left)
        self.deaf: set[str] = set()  # usernames whose sessions ignore a disconnect
        self.events: list[str] = []
        self.router = Router(
            {
                LOGIN: fixture("login_ok"),
                SERVER_INFO: fixture("server_info"),
                USERS: lambda request: users_route(self.users)(request),
                GROUPS: lambda request: users_route(self.groups)(request),
                STATUS: self._status,
                SET: self._set,
                DISCONNECT: self._disconnect,
            }
        )
        settings = Settings(
            url="https://as.example:943",
            user=user,
            password="write-test-password",
            config_dir=tmp_path,
            write_tools=True,
            approval=mode,  # type: ignore[arg-type]
        )
        self.settings = settings
        self.mcp = build(settings, transport=self.router.transport())

    def _status(self, request: httpx.Request) -> httpx.Response:
        listed = [*self.sessions, *(s for s, _ in self.ending)]
        self.ending = [(s, left - 1) for s, left in self.ending if left > 1]
        return httpx.Response(200, json={"vpn_clients": listed, "vpn_daemons": {}})

    def _set(self, request: httpx.Request) -> httpx.Response:
        for change in json.loads(request.content):
            self.events.append(f"deny {change['name']}")
            for index, user in enumerate(self.users):
                if user["name"] == change["name"]:
                    self.users[index] = {**user, "deny": own_value(change["deny"])}
        return httpx.Response(200, json=None)

    def _disconnect(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        users = body.get("users", [])
        clients = [(c["daemon_id"], c["client_id"]) for c in body.get("clients", [])]
        self.events.append(f"disconnect {users or clients}")
        hit = [
            s
            for s in self.sessions
            if s["username"] in users or (s["daemon_id"], s["client_id"]) in clients
        ]
        if not hit:
            return httpx.Response(404, json=MISSING)
        for found in hit:
            if found["username"] in self.deaf:
                continue
            self.sessions.remove(found)
            if self.lag:
                self.ending.append((found, self.lag))
        return httpx.Response(200, json=None)

    def end(self, username: str) -> None:
        """The user's client goes away by itself; the status still lists it."""
        gone = [s for s in self.sessions if s["username"] == username]
        self.sessions = [s for s in self.sessions if s["username"] != username]
        self.ending += [(s, max(self.lag, 1)) for s in gone]

    async def call(self, tool: str, args: dict[str, Any], **options: Any) -> Any:
        return await call_tool(self.mcp, tool, args, **options)

    def sent(self, route: tuple[str, str]) -> list[Any]:
        return [body_of(request) for request in self.router.sent(*route)]

    def audit(self) -> list[dict[str, Any]]:
        path = self.tmp_path / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text("utf-8").splitlines()]

    def denied(self, name: str) -> bool:
        return next(u for u in self.users if u["name"] == name)["deny"]["value"]

    def connected(self, name: str) -> int:
        return len([s for s in self.sessions if s["username"] == name])


async def approve_after(
    server: FakeServer, change: Any, tool: str, args: dict, *, mode: str = "legacy"
) -> Any:
    async def handler(message, response_type, params, context):
        change()
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    async with Client(server.mcp, mode=mode, elicitation_handler=handler) as client:
        return (await client.call_tool(tool, args)).structured_content


# --- block_user -------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
async def test_block_sets_deny_before_it_disconnects(tmp_path: Path, mode: str) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "block_user", {"usernames": ["alice"]}, mode=mode, seen=seen
    )
    assert server.events == ["deny alice", "disconnect ['alice']"]
    assert server.sent(SET) == [[{"name": "alice", "deny": True}]]
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 2
    assert item["before"]["deny"] is False and item["after"]["deny"] is True
    assert item["before"]["sessions"] == [
        short("alice", "openvpn_1", 0),
        short("alice", "openvpn_2", 1),
    ]
    assert item["after"]["sessions"] == []
    assert server.denied("alice") and server.connected("alice") == 0
    assert server.connected("bob") == 1 and not server.denied("bob")
    assert result["notes"] == [NOTE_LIVE]
    assert seen[0] == (
        "Server: https://as.example:943\n"
        "Action: Block user (1 item): alice\n"
        f"Total: disconnects 2 active sessions, {clean(NOTE_DOWNLOAD_LINK, 100)}\n"
        "\n"
        "- alice\n"
        "    deny: false -> true\n"
        "    also: disconnects 2 active session(s)\n"
        f"    also: {NOTE_DOWNLOAD_LINK}"
    )
    (line,) = server.audit()
    assert line["tool"] == "block_user" and line["outcome"] == "applied"


@pytest.mark.parametrize("name", ["openvpn", "OpenVPN", "OPENVPN"])
@pytest.mark.parametrize("mode", ["prompt", "auto"])
async def test_blocking_the_own_account_is_refused_before_any_request(
    tmp_path: Path, name: str, mode: str
) -> None:
    server = FakeServer(tmp_path, mode=mode)
    server.users.append(record("OpenVPN"))
    server.users.append(record("OPENVPN"))
    with pytest.raises(ToolError) as refused:
        await server.call("block_user", {"usernames": ["alice", name]})
    assert str(refused.value) == MSG_LOCKOUT.format(name="openvpn")
    assert server.sent(SET) == [] and server.sent(DISCONNECT) == []
    assert not server.denied("alice")
    assert [line["outcome"] for line in server.audit()] == ["refused_lockout"] * 2


async def test_the_own_account_is_the_one_signed_in_not_the_name_openvpn(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, user="alice")
    server.users[1] = record("alice", admin=own_value(True))
    with pytest.raises(ToolError, match="lock `as-mcp-server` out"):
        await server.call("block_user", {"usernames": ["alice"]})
    result = await server.call("block_user", {"usernames": ["openvpn"]})
    assert result["items"][0]["outcome"] == "done" and server.denied("openvpn")


async def test_block_in_auto_mode_needs_no_prompt(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    result = await server.call("block_user", {"usernames": ["bob"]}, answer="none")
    assert result["approval"] == "auto" and result["items"][0]["outcome"] == "done"
    assert server.denied("bob") and server.connected("bob") == 0
    assert not server.denied("Bob")


async def test_block_without_sessions_skips_the_disconnect(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call("block_user", {"usernames": ["Bob"]}, seen=seen)
    assert server.sent(DISCONNECT) == []
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 0
    assert "also: disconnects 0 active session(s)" in seen[0]
    assert server.denied("Bob") and not server.denied("bob")
    assert server.connected("bob") == 1  # bob is another user


async def test_a_session_that_survives_the_block_is_reported(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.deaf = {"alice"}
    result = await server.call("block_user", {"usernames": ["alice", "bob"]})
    first, second = result["items"]
    assert first["outcome"] == "partial"
    assert first["detail"] == f"{MSG_STILL_CONNECTED} (done: deny set)"
    assert server.denied("alice")
    assert second["outcome"] == "not attempted" and not server.denied("bob")
    assert [line["outcome"] for line in server.audit()] == ["partial"]


async def test_a_session_that_stays_listed_for_a_moment_is_waited_for(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.lag = 3
    result = await server.call("block_user", {"usernames": ["alice"]})
    assert result["items"][0]["outcome"] == "done"
    server.sessions.append(session("bob", "openvpn_4", 5))
    server.lag = 9  # longer than the tool waits
    result = await server.call("block_user", {"usernames": ["bob"]})
    assert result["items"][0]["outcome"] == "partial"


async def test_a_session_that_ended_just_before_the_block_does_not_fail_it(
    tmp_path: Path,
) -> None:
    """The status still lists it, the disconnect answers 404, then it is gone."""
    server = FakeServer(tmp_path)
    server.lag = 4  # listed for the three reads before the disconnect, and one after
    server.end("bob")
    result = await server.call("block_user", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "done" and server.denied("bob")
    assert len(server.sent(DISCONNECT)) == 1


async def test_a_disconnect_that_fails_after_deny_is_partial_and_says_what_to_call(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.router.routes[DISCONNECT] = [(500, {"reason": "daemon is busy"})]
    result = await server.call("block_user", {"usernames": ["alice"]})
    (item,) = result["items"]
    assert item["outcome"] == "partial" and server.denied("alice")
    assert "daemon is busy" in item["detail"]
    assert item["detail"].endswith(
        f"Call disconnect_vpn_sessions for this user. {NOTE_NO_SESSION} "
        "(done: deny set)"
    )


async def test_sessions_that_cannot_be_read_after_deny_are_a_partial_result(
    tmp_path: Path,
) -> None:
    # bob has no session. The tool cannot know that, so it names the tool to call
    # and what its "no active VPN session" answer means.
    server = FakeServer(tmp_path)

    def busy_once_blocked(request: httpx.Request) -> httpx.Response:
        if server.denied("bob"):
            return httpx.Response(500, json={"reason": "status is busy"})
        return server._status(request)

    server.router.routes[STATUS] = [busy_once_blocked]
    result = await server.call("block_user", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "partial" and server.denied("bob")
    assert "status is busy" in item["detail"]
    assert NOTE_NO_SESSION in item["detail"]
    assert NOTE_NO_SESSION == (
        "If the response indicates that a user has no active VPN session, that "
        "user is already disconnected."
    )


async def test_the_block_preview_and_result_mention_the_download_link(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call("block_user", {"usernames": ["alice"]}, seen=seen)
    assert NOTE_DOWNLOAD_LINK in seen[0]
    assert result["items"][0]["download_links"] == NOTE_DOWNLOAD_LINK
    assert "still returns a profile" in NOTE_DOWNLOAD_LINK


async def test_block_user_has_no_disconnect_parameter(tmp_path: Path) -> None:
    async with Client(FakeServer(tmp_path).mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    assert set(tools["block_user"].input_schema["properties"]) == {"usernames"}
    assert tools["block_user"].annotations.destructive_hint is True
    assert tools["disconnect_vpn_sessions"].annotations.destructive_hint is True
    assert "update_user" in tools["block_user"].description
    for name in ("block_user", "disconnect_vpn_sessions"):
        assert tools[name].annotations.read_only_hint is False
        assert tools[name].annotations.idempotent_hint is False
    for name in tools_sessions.TOOLS:
        assert tools[name].meta["fastmcp"]["tags"] == ["write"]
    read_only = build(Settings(url="https://as.example:943", user="u", password="p"))
    async with Client(read_only) as client:
        names = {tool.name for tool in await client.list_tools()}
    assert not names & set(tools_sessions.TOOLS)


@pytest.mark.parametrize("name", ["staff", "nobody", "ALICE", "__DEFAULT__"])
async def test_a_group_name_is_refused_as_a_block_target(
    tmp_path: Path, name: str
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError):
        await server.call("block_user", {"usernames": ["alice", name]})
    assert server.sent(SET) == [] and not server.denied("alice")


async def test_a_user_who_is_already_blocked_is_blocked_again_without_harm(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call("block_user", {"usernames": ["carol"]}, seen=seen)
    assert "deny: true -> true" in seen[0]
    assert result["items"][0]["outcome"] == "done"


async def test_a_declined_block_changes_nothing(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as refused:
        await server.call("block_user", {"usernames": ["alice"]}, answer="no")
    assert str(refused.value) == MSG_CANCELLED
    assert server.events == [] and not server.denied("alice")


async def test_a_session_that_appears_during_the_prompt_refuses_the_block(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as refused:
        await approve_after(
            server,
            lambda: server.sessions.append(session("Bob", "openvpn_9", 9)),
            "block_user",
            {"usernames": ["Bob"]},
        )
    assert str(refused.value) == MSG_CHANGED and server.events == []


async def test_a_user_who_is_not_shown_as_blocked_afterwards_is_partial(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.router.routes[SET] = [(200, None)]  # accepted, not stored
    result = await server.call("block_user", {"usernames": ["Bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "partial"
    assert item["detail"] == (
        "Access Server does not show the user as blocked (done: written)"
    )


# --- disconnect_vpn_sessions ------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
async def test_three_users_send_three_disconnect_requests_with_one_target_each(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "disconnect_vpn_sessions",
        {"usernames": ["alice", "bob", "openvpn"]},
        mode=mode,
        seen=seen,
    )
    assert [body["users"] for body in server.sent(DISCONNECT)] == [
        ["alice"],
        ["bob"],
        ["openvpn"],  # the own account may be disconnected
    ]
    assert [item["outcome"] for item in result["items"]] == ["done"] * 3
    assert [item["disconnected"] for item in result["items"]] == [2, 1, 1]
    assert server.sessions == [] and server.sent(SET) == []
    assert len(seen) == 1
    assert seen[0].startswith(
        "Server: https://as.example:943\n"
        "Action: Disconnect VPN sessions (3 items): alice, bob, openvpn\n"
        "Total: disconnects 4 active sessions, "
        f'reason in the server log: "{DEFAULT_REASON}"\n'
        "\n"
        "- alice\n"
        "    active sessions: 2 -> 0\n"
        "    also: disconnects 2 active session(s)\n"
        "    also: disconnect openvpn_1/0 (alice)\n"
        "    also: disconnect openvpn_2/1 (alice)\n"
        f'    also: reason in the server log: "{DEFAULT_REASON}"\n'
        "- bob\n"
    )
    assert result["items"][0]["after"] == {"sessions": []}


async def test_the_text_shown_to_the_vpn_user_is_fixed(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    await server.call(
        "disconnect_vpn_sessions", {"usernames": ["bob"], "reason": "laptop lost"}
    )
    assert server.sent(DISCONNECT) == [
        {"reason": "laptop lost", "client_reason": CLIENT_REASON, "users": ["bob"]}
    ]
    assert CLIENT_REASON == "Disconnected by your administrator."
    async with Client(server.mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    assert set(tools["disconnect_vpn_sessions"].input_schema["properties"]) == {
        "usernames",
        "sessions",
        "reason",
    }


async def test_disconnect_never_sends_ignore_missing_user(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    await server.call("disconnect_vpn_sessions", {"usernames": ["bob"]})
    await server.call("block_user", {"usernames": ["alice"]})
    for request in server.router.requests:
        assert b"ignore_missing" not in request.content


@pytest.mark.parametrize(
    "reason",
    ["line one\nline two", "tab\there", "", "   ", "x" * 201, chr(0x2028), chr(0x202E)],
)
async def test_a_reason_with_a_newline_is_rejected(tmp_path: Path, reason: str) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError):
        await server.call(
            "disconnect_vpn_sessions", {"usernames": ["bob"], "reason": reason}
        )
    assert server.router.requests == []


@pytest.mark.parametrize(
    "args",
    [
        {},
        {
            "usernames": ["bob"],
            "sessions": [{"daemon_id": "openvpn_1", "client_id": 2}],
        },
        {"usernames": []},
        {"sessions": []},
    ],
)
async def test_usernames_and_sessions_together_or_neither_are_refused(
    tmp_path: Path, args: dict[str, Any]
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as refused:
        await server.call("disconnect_vpn_sessions", args)
    assert str(refused.value) == "Give exactly one of usernames or sessions."
    assert server.router.requests == []


async def test_one_session_of_a_user_is_disconnected_and_the_other_stays(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "disconnect_vpn_sessions",
        {"sessions": [{"daemon_id": "openvpn_2", "client_id": 1}]},
        seen=seen,
    )
    assert server.sent(DISCONNECT) == [
        {
            "reason": DEFAULT_REASON,
            "client_reason": CLIENT_REASON,
            "clients": [{"daemon_id": "openvpn_2", "client_id": 1}],
        }
    ]
    (item,) = result["items"]
    assert item["target"] == "session openvpn_2/1" and item["outcome"] == "done"
    assert item["before"] == {"sessions": [short("alice", "openvpn_2", 1)]}
    assert "- session openvpn_2/1\n    active sessions: 1 -> 0\n" in seen[0]
    assert "also: disconnect openvpn_2/1 (alice)" in seen[0]
    assert server.connected("alice") == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"daemon_id": "openvpn_1"},
        {"daemon_id": "openvpn_1", "client_id": -1},
        {"daemon_id": "open vpn", "client_id": 0},
        {"daemon_id": "openvpn_1", "client_id": 0, "username": "alice"},
        {"daemon_id": "", "client_id": 0},
    ],
)
async def test_a_malformed_session_is_refused_before_any_request(
    tmp_path: Path, bad: dict[str, Any]
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError):
        await server.call("disconnect_vpn_sessions", {"sessions": [bad]})
    assert server.router.requests == []


async def test_a_user_without_a_session_or_a_session_that_is_gone_refuses_the_call(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as refused:
        await server.call("disconnect_vpn_sessions", {"usernames": ["bob", "Bob"]})
    assert "is listed more than once" in str(refused.value)
    with pytest.raises(ToolError) as refused:
        await server.call("disconnect_vpn_sessions", {"usernames": ["bob", "carol"]})
    assert str(refused.value) == (
        "carol has no active VPN session on this Access Server (names are "
        "case-sensitive). Nothing was disconnected; call again without this name."
    )
    with pytest.raises(ToolError) as refused:
        await server.call(
            "disconnect_vpn_sessions",
            {"sessions": [{"daemon_id": "openvpn_7", "client_id": 3}]},
        )
    assert str(refused.value).startswith(
        "There is no VPN session openvpn_7/3 on this Access Server"
    )
    assert server.sent(DISCONNECT) == [] and server.connected("bob") == 1


async def test_sessions_of_a_user_whose_record_is_gone_can_be_disconnected(
    tmp_path: Path,
) -> None:
    """Measured: a session survives the deletion of its user."""
    server = FakeServer(tmp_path)
    server.sessions.append(session("deleted-user", "openvpn_5", 0))
    result = await server.call(
        "disconnect_vpn_sessions", {"usernames": ["deleted-user"]}
    )
    assert result["items"][0]["outcome"] == "done"


async def test_a_session_that_ended_before_the_disconnect_counts_as_done(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.lag = 2
    server.end("bob")  # still listed, already gone
    result = await server.call("disconnect_vpn_sessions", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "done" and len(server.sent(DISCONNECT)) == 1


async def test_after_a_404_a_target_that_is_still_connected_is_failed(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.router.routes[DISCONNECT] = [(404, MISSING)]
    result = await server.call(
        "disconnect_vpn_sessions", {"usernames": ["bob", "alice"]}
    )
    first, second = result["items"]
    assert first["outcome"] == "failed"
    assert first["detail"] == (
        "Access Server did not find the session to disconnect (404), but still "
        "lists it as connected."
    )
    assert second["outcome"] == "not attempted"
    assert len(server.sent(DISCONNECT)) == 1  # not repeated


async def test_a_session_that_stays_listed_after_the_disconnect_is_partial(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.deaf = {"bob"}
    result = await server.call("disconnect_vpn_sessions", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "partial"
    assert item["detail"] == "Access Server still lists the session (done: written)"


async def test_a_client_that_reconnects_at_once_is_not_a_failed_disconnect(
    tmp_path: Path,
) -> None:
    """disconnect does not block: the client may be back before the check."""
    server = FakeServer(tmp_path)
    original = server._disconnect

    def disconnect_then_reconnect(request: httpx.Request) -> httpx.Response:
        answer = original(request)
        again = session("bob", "openvpn_1", 2)
        server.sessions.append({**again, "connected_since": "2026-11-14T11:11:11Z"})
        return answer

    server.router.routes[DISCONNECT] = [disconnect_then_reconnect]
    result = await server.call("disconnect_vpn_sessions", {"usernames": ["bob"]})
    assert result["items"][0]["outcome"] == "done"


async def test_a_ghost_session_and_a_client_that_reconnects_is_not_a_failure(
    tmp_path: Path,
) -> None:
    """The only listed session ended a moment ago (404), and the client is back
    before the list settles: the new session is not the one that was asked for."""
    server = FakeServer(tmp_path)
    server.lag = 2
    server.end("bob")
    original = server._disconnect

    def missing_then_reconnect(request: httpx.Request) -> httpx.Response:
        answer = original(request)
        again = session("bob", "openvpn_1", 7)
        server.sessions.append({**again, "connected_since": "2026-11-14T11:11:11Z"})
        return answer

    server.router.routes[DISCONNECT] = [missing_then_reconnect]
    result = await server.call("disconnect_vpn_sessions", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert server.connected("bob") == 1


async def test_a_block_whose_write_times_out_is_not_sent_again(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow")

    server.router.routes[SET] = [slow]
    result = await server.call("block_user", {"usernames": ["alice", "bob"]})
    first, second = result["items"]
    assert first["outcome"] == "unknown_after_timeout"
    assert "not repeated" in first["detail"]
    assert second["outcome"] == "not attempted"
    assert len(server.router.sent(*SET)) == 1
    assert server.sent(DISCONNECT) == []


async def test_a_block_that_arrived_but_timed_out_says_the_user_is_still_connected(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    original = server._set

    def applied_but_slow(request: httpx.Request) -> httpx.Response:
        original(request)
        raise httpx.ReadTimeout("slow")

    server.router.routes[SET] = [applied_but_slow]
    result = await server.call("block_user", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "unknown_after_timeout"
    assert item["detail"].endswith(f"Read afterwards: {MSG_STILL_CONNECTED}.")
    assert item["after"]["deny"] is True and len(item["after"]["sessions"]) == 1


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("block_user", {"usernames": ["bob", "BOB"]}),
        ("disconnect_vpn_sessions", {"usernames": ["alice", "Alice"]}),
    ],
)
async def test_one_name_in_two_letter_cases_is_a_duplicate(
    tmp_path: Path, tool: str, args: dict
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match="is listed more than once"):
        await server.call(tool, args)
    assert server.router.sent(*SET) == [] and server.sent(DISCONNECT) == []


async def test_the_support_report_never_reaches_the_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    server = report_server(tmp_path)
    with caplog.at_level(logging.DEBUG):
        await server.call("create_support_report", {})
    assert "MARKER" not in caplog.text and "Support summary" not in caplog.text


async def test_a_session_that_ends_during_the_prompt_refuses_the_disconnect(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as refused:
        await approve_after(
            server,
            lambda: server.sessions.pop(0),
            "disconnect_vpn_sessions",
            {"usernames": ["alice"]},
        )
    assert str(refused.value) == MSG_CHANGED and server.sent(DISCONNECT) == []


async def test_byte_counters_of_a_session_are_not_a_change(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)

    def traffic() -> None:
        server.sessions[2]["bytes_sent"] += 5000

    result = await approve_after(
        server, traffic, "disconnect_vpn_sessions", {"usernames": ["bob"]}
    )
    assert result["items"][0]["outcome"] == "done"


async def test_more_than_100_sessions_are_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    many = [{"daemon_id": "openvpn_1", "client_id": n} for n in range(101)]
    with pytest.raises(ToolError, match="the maximum limit is `100`"):
        await server.call("disconnect_vpn_sessions", {"sessions": many})
    assert server.sent(DISCONNECT) == []


# --- helpers for the user and group tools -----------------------------------------


async def test_sessions_of_matches_the_exact_name_and_drops_the_counters(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.sessions.append(session("Bob", "openvpn_0", 7))
    from as_mcp_server.client import ClientHolder

    client = ClientHolder(server.settings, transport=server.router.transport()).get()
    assert await sessions_of(client, ["bob", "Bob", "nobody"]) == [
        short("Bob", "openvpn_0", 7),
        short("bob", "openvpn_1", 2),
    ]
    assert await sessions_of(client, ["BOB"]) == []
    with pytest.raises(ValueError, match="exactly one"):
        await disconnect(client)
    with pytest.raises(ValueError, match="exactly one"):
        await disconnect(
            client, user="bob", session=Session(daemon_id="openvpn_1", client_id=2)
        )


def test_not_disconnected_names_only_newly_blocked_users_with_a_session() -> None:
    def effect(name: str, before: bool, after: bool) -> Effect:
        return Effect("user", name, state(deny=before), state(deny=after))

    effects = [
        effect("alice", False, True),
        effect("bob", False, True),  # no session
        effect("carol", True, True),  # was blocked already
        effect("dave", False, False),
        Effect("group", "staff", state(deny=False), state(deny=True)),
    ]
    sessions = [short("alice"), short("carol"), short("dave"), short("staff")]
    assert not_disconnected(effects, sessions) == (
        MSG_NOT_DISCONNECTED.format(name="alice"),
    )
    assert not_disconnected(effects, []) == ()


# --- create_support_report --------------------------------------------------------

REPORT = ("GET", "/api/support/report")
REPORT_TEXT = (
    "===== Support summary =====\n"
    "host.name                               : as.example\n"
    "auth.radius.0.server.0.secret           : [redacted]\n"
    "admin note: \u0436\u0430\u043d\u043d\u0430 MARKER-3f9a\n"
)
REPORT_NAME = re.compile(r"^\d{8}-\d{6}-support-report-access-server(-2)?\.txt$")


def report_server(tmp_path: Path, response: httpx.Response | None = None) -> FakeServer:
    server = FakeServer(tmp_path)
    answer = response or httpx.Response(200, text=REPORT_TEXT)
    server.router.routes[REPORT] = [lambda request: answer]
    return server


def saved(tmp_path: Path) -> list[Path]:
    folder = tmp_path / "output"
    return sorted(folder.iterdir()) if folder.is_dir() else []


@pytest.mark.parametrize("mode", MODES)
async def test_the_support_report_goes_to_a_file_and_not_into_the_result(
    tmp_path: Path, mode: str
) -> None:
    server = report_server(tmp_path)
    seen: list[str] = []
    result = await server.call("create_support_report", {}, mode=mode, seen=seen)
    (path,) = saved(tmp_path)
    assert result == {
        "path": str(path),
        "size_bytes": len(REPORT_TEXT.encode("utf-8")),
        "reminder": DELIVERY_REMINDER,
    }
    assert REPORT_NAME.match(path.name)
    assert path.read_bytes() == REPORT_TEXT.encode("utf-8")
    assert result["size_bytes"] > len(REPORT_TEXT)  # bytes, not characters
    assert "MARKER" not in json.dumps(result) and "Support summary" not in str(result)
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert seen == []  # nobody is asked to approve a read
    (line,) = server.audit()
    assert line["tool"] == "create_support_report"
    assert line["target"] == "support report"
    assert line["outcome"] == "applied"
    assert line["approval"] == "none"
    assert line["after"] == {"path": str(path), "size_bytes": result["size_bytes"]}
    assert line["server_version"] and line["error"] is None
    audit_text = (tmp_path / "audit.jsonl").read_text("utf-8")
    assert "MARKER" not in audit_text and "Support summary" not in audit_text
    asked = {(r.method, r.url.path) for r in server.router.requests}
    assert asked == {LOGIN, ("GET", "/api/server/info"), REPORT}


CUT = "[redacted by as-mcp-server]"
SECTION = "-" * 53 + " ConfigQuery " + "-" * 54 + "\n"
KEY_BODY = "QVNNQ1BURVNUS0VZTElORTAx\nQVNNQ1BURVNUS0VZTElORTAy\n"
EC_KEY = f"-----BEGIN EC PRIVATE KEY-----\n{KEY_BODY}-----END EC PRIVATE KEY-----\n"
PORT = "admin_ui.https.port                     : 943\n"
# How 3.2.4 and 3.1.0 print the two settings (measured with planted values).
AS_PRINTED = (
    SECTION
    + f"acme.internal.cert_private_key          : {EC_KEY}\n"
    + f"acme.internal.private_key               : {EC_KEY}\n"
    + PORT
)
AS_PRINTED_CUT = (
    SECTION
    + f"acme.internal.cert_private_key          : {CUT}\n\n"
    + f"acme.internal.private_key               : {CUT}\n\n"
    + PORT
)
CERTIFICATE = "-----BEGIN CERTIFICATE-----\nTUFSS0VS\n-----END CERTIFICATE-----\n"
PUBLIC = "-----BEGIN PUBLIC KEY-----\nTUFSS0VS\n-----END PUBLIC KEY-----\n"
REPORTS = {
    "as Access Server prints the two acme settings": (AS_PRINTED, AS_PRINTED_CUT),
    "a key on one line": (
        'acme.internal.private_key : {"kty":"EC","d":"TUFSS0VS"}\n' + PORT,
        f"acme.internal.private_key : {CUT}\n" + PORT,
    ),
    "a key inside one line": (
        '"k": "-----BEGIN PRIVATE KEY-----\\nTUFSS0VS\\n-----END PRIVATE KEY-----",\n',
        f'"k": "{CUT}",\n',
    ),
    "a key outside the settings": (
        f"some file:\n{EC_KEY}the next line\n",
        f"some file:\n{CUT}\nthe next line\n",
    ),
    "a key with header lines of its own": (
        "x.priv_key: -----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
        f"DEK-Info: AES-256-CBC,00\n\n{KEY_BODY}-----END RSA PRIVATE KEY-----\n{PORT}",
        f"x.priv_key: {CUT}\n{PORT}",
    ),
    "a key that never ends, then a section": (
        f"-----BEGIN ENCRYPTED PRIVATE KEY-----\n{KEY_BODY}{SECTION}{PORT}",
        f"{CUT}\n{SECTION}{PORT}",
    ),
    "a key that never ends, then the end": (
        f"{PORT}-----BEGIN PRIVATE KEY-----\n{KEY_BODY}",
        f"{PORT}{CUT}\n",
    ),
    "line ends of the server are kept": (
        f"a.private_key : TUFSS0VS\r\n{PORT}".replace("943\n", "943\r\n"),
        f"a.private_key : {CUT}\r\n{PORT}".replace("943\n", "943\r\n"),
    ),
}
KEPT = (
    "cs.priv_key                             : [redacted]\n"
    "x.private_key                           : \n"
    "x.private_key_note: \r\n"
    + CERTIFICATE
    + PUBLIC
    + "a line about a private_key : in a sentence\n"
    + PORT
)


@pytest.mark.parametrize("name", REPORTS)
async def test_a_private_key_in_the_support_report_is_not_saved(
    tmp_path: Path, name: str
) -> None:
    # Access Server prints acme.internal.private_key and acme.internal.cert_private_key
    # in clear (QA, on a server with a Let's Encrypt certificate).
    report, expected = REPORTS[name]
    server = report_server(tmp_path, httpx.Response(200, text=report))
    result = await server.call("create_support_report", {})
    (path,) = saved(tmp_path)
    assert path.read_bytes().decode("utf-8") == expected
    assert result["size_bytes"] == len(expected.encode("utf-8"))


async def test_a_support_report_without_a_private_key_is_saved_as_it_is(
    tmp_path: Path,
) -> None:
    server = report_server(tmp_path, httpx.Response(200, text=KEPT))
    await server.call("create_support_report", {})
    (path,) = saved(tmp_path)
    assert path.read_bytes().decode("utf-8") == KEPT


async def test_the_support_report_is_given_five_minutes(tmp_path: Path) -> None:
    server = report_server(tmp_path)
    await server.call("create_support_report", {})
    (request,) = server.router.sent(*REPORT)
    assert request.extensions["timeout"]["read"] == 300.0
    (login,) = server.router.sent(*LOGIN)
    assert login.extensions["timeout"]["read"] == 30.0


async def test_the_support_report_needs_no_approval_prompt(tmp_path: Path) -> None:
    server = report_server(tmp_path)
    result = await server.call("create_support_report", {}, answer="none")
    assert Path(result["path"]).is_file()


async def test_two_support_reports_are_two_files(tmp_path: Path) -> None:
    server = report_server(tmp_path)
    first = await server.call("create_support_report", {})
    second = await server.call("create_support_report", {})
    assert first["path"] != second["path"] and len(saved(tmp_path)) == 2


async def test_the_report_is_not_asked_for_when_it_could_not_be_saved(
    tmp_path: Path,
) -> None:
    (tmp_path / "output").write_text("a file where the folder should be")
    server = report_server(tmp_path)
    with pytest.raises(ToolError, match="Cannot write to the output folder"):
        await server.call("create_support_report", {})
    assert server.router.sent(*REPORT) == []


async def test_a_failed_support_report_leaves_no_file(tmp_path: Path) -> None:
    server = report_server(tmp_path, httpx.Response(500, json={"detail": "boom"}))
    with pytest.raises(ToolError) as error:
        await server.call("create_support_report", {})
    assert saved(tmp_path) == []
    (line,) = server.audit()
    assert line["outcome"] == "failed" and line["error"] == str(error.value)
    assert line["after"] is None


async def test_every_support_report_leaves_one_audit_line(tmp_path: Path) -> None:
    server = report_server(tmp_path)
    await server.call("create_support_report", {})
    await server.call("create_support_report", {})
    assert [line["outcome"] for line in server.audit()] == ["applied", "applied"]


@pytest.mark.parametrize("body", ["", " \n\t\n"])
async def test_an_empty_support_report_is_an_error_and_not_a_file(
    tmp_path: Path, body: str
) -> None:
    server = report_server(tmp_path, httpx.Response(200, text=body))
    with pytest.raises(ToolError) as error:
        await server.call("create_support_report", {})
    assert str(error.value) == MSG_EMPTY_REPORT
    assert saved(tmp_path) == []


async def test_the_support_report_is_a_read_tool_that_exists_only_in_write_mode(
    tmp_path: Path,
) -> None:
    async with Client(report_server(tmp_path).mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    tool = tools["create_support_report"]
    assert tool.annotations.read_only_hint is True
    assert tool.annotations.destructive_hint is False
    assert tool.input_schema.get("properties", {}) == {}
    for fact in ("file", "minutes", "sensitive", "not returned"):
        assert fact in tool.description, fact
    read_only = build(Settings(url="https://as.example:943", user="u", password="p"))
    async with Client(read_only) as client:
        names = {tool.name for tool in await client.list_tools()}
    assert "create_support_report" not in names


# --- cluster: sessions on other nodes ---------------------------------------------

NODES = ("GET", "/api/cluster/nodes/list")
NODE_HEADER = "X-OpenVPN-AS-Node"


class ClusterServer(FakeServer):
    """Two nodes that share the users. Each node lists and disconnects only its own
    sessions; a request with the node header is forwarded to that node, and a node
    that is down answers 500, as measured on a two-node cluster of 3.2.4."""

    def __init__(self, tmp_path: Path, **options: Any) -> None:
        super().__init__(tmp_path, **options)
        self.by_node = {
            "n1": [session("bob", "openvpn_1", 0)],
            "n2": [session("alice", "openvpn_1", 0), session("bob", "openvpn_2", 1)],
        }
        self.down: set[str] = set()
        self.router.routes[NODES] = [self._nodes]
        self.router.routes[STATUS] = [self._on_node(self._status)]
        self.router.routes[DISCONNECT] = [self._on_node(self._disconnect)]

    def _nodes(self, request: httpx.Request) -> httpx.Response:
        nodes = {
            name: {"name": name, "api_endpoint": f"https://{name}:943"}
            for name in self.by_node
        }
        return httpx.Response(200, json={"nodes": nodes})

    def _on_node(self, route: Any) -> Any:
        def forwarded(request: httpx.Request) -> httpx.Response:
            node = request.headers.get(NODE_HEADER, "n1")
            if node in self.down or node not in self.by_node:
                return httpx.Response(500, json={"detail": "Internal server error"})
            self.sessions = self.by_node[node]
            if route == self._disconnect:
                self.events.append(f"on {node}")
            response = route(request)
            self.by_node[node] = self.sessions
            return response

        return forwarded

    def connected(self, name: str) -> int:
        return len(
            [s for node in self.by_node.values() for s in node if s["username"] == name]
        )


async def test_block_disconnects_a_session_on_another_cluster_node(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    result = await server.call("block_user", {"usernames": ["alice"]})
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 1
    assert item["before"]["sessions"] == [{**short("alice"), "node": "n2"}]
    assert server.events == ["deny alice", "on n2", "disconnect ['alice']"]
    assert server.connected("alice") == 0 and server.connected("bob") == 2


async def test_block_disconnects_the_sessions_of_one_user_on_every_node(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    result = await server.call("block_user", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 2
    assert server.events == [
        "deny bob",
        "on n1",
        "disconnect ['bob']",
        "on n2",
        "disconnect ['bob']",
    ]
    assert server.connected("bob") == 0 and server.connected("alice") == 1


async def test_disconnect_by_user_reaches_the_other_cluster_node(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    result = await server.call("disconnect_vpn_sessions", {"usernames": ["alice"]})
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 1
    assert server.connected("alice") == 0


async def test_a_cluster_node_that_is_down_is_named_and_the_block_stays(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    server.down.add("n2")
    result = await server.call("block_user", {"usernames": ["alice"]})
    (item,) = result["items"]
    assert item["outcome"] == "partial"
    assert MSG_NODE_DOWN.format(node="n2") in item["detail"]
    assert server.denied("alice") and server.connected("alice") == 1


async def test_a_user_whose_node_is_down_is_not_called_disconnected(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    server.down.add("n2")
    with pytest.raises(ToolError) as refused:
        await server.call("disconnect_vpn_sessions", {"usernames": ["alice"]})
    assert str(refused.value) == MSG_NODE_DOWN.format(node="n2")
    assert server.connected("alice") == 1 and "on n1" not in server.events


async def test_a_disconnect_by_name_with_one_node_down_is_partial(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    server.down.add("n2")
    result = await server.call("disconnect_vpn_sessions", {"usernames": ["bob"]})
    (item,) = result["items"]
    assert item["outcome"] == "partial"
    assert MSG_NODE_DOWN.format(node="n2") in item["detail"]
    assert server.connected("bob") == 1 and server.by_node["n1"] == []


async def test_a_user_without_a_session_on_any_cluster_node_is_refused_as_before(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    with pytest.raises(ToolError, match="carol has no active VPN session"):
        await server.call("disconnect_vpn_sessions", {"usernames": ["carol"]})


async def test_a_single_server_gets_no_node_header(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.router.routes[NODES] = [(200, {"nodes": {}})]
    result = await server.call("block_user", {"usernames": ["alice"]})
    assert result["items"][0]["outcome"] == "done"
    assert result["items"][0]["before"]["sessions"] == [
        short("alice", "openvpn_1", 0),
        short("alice", "openvpn_2", 1),
    ]
    assert not [r for r in server.router.requests if NODE_HEADER in r.headers]


async def test_one_session_of_another_cluster_node_is_disconnected_by_its_node(
    tmp_path: Path,
) -> None:
    """alice on n2 and bob on n1 have the same daemon_id and client_id."""
    server = ClusterServer(tmp_path)
    target = {"daemon_id": "openvpn_1", "client_id": 0, "node": "n2"}
    seen: list[str] = []
    result = await server.call(
        "disconnect_vpn_sessions", {"sessions": [target]}, seen=seen
    )
    (item,) = result["items"]
    assert item["outcome"] == "done"
    assert item["target"] == "session openvpn_1/0 on n2"
    assert item["before"]["sessions"] == [{**short("alice"), "node": "n2"}]
    assert server.events == ["on n2", "disconnect [('openvpn_1', 0)]"]
    assert server.connected("alice") == 0 and server.connected("bob") == 2
    assert "session openvpn_1/0 on n2" in seen[0]


async def test_in_a_cluster_a_session_without_its_node_is_refused(
    tmp_path: Path,
) -> None:
    server = ClusterServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call(
            "disconnect_vpn_sessions",
            {"sessions": [{"daemon_id": "openvpn_1", "client_id": 0}]},
        )
    assert str(error.value) == MSG_NODE_NEEDED
    assert server.events == []


async def test_a_session_of_an_unknown_cluster_node_is_refused(tmp_path: Path) -> None:
    server = ClusterServer(tmp_path)
    target = {"daemon_id": "openvpn_1", "client_id": 0, "node": "n9"}
    with pytest.raises(ToolError) as error:
        await server.call("disconnect_vpn_sessions", {"sessions": [target]})
    assert str(error.value) == MSG_NO_SUCH_NODE.format(node="n9")
    assert server.events == []


async def test_a_single_server_refuses_a_session_with_a_node(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    target = {"daemon_id": "openvpn_1", "client_id": 0, "node": "n2"}
    with pytest.raises(ToolError) as error:
        await server.call("disconnect_vpn_sessions", {"sessions": [target]})
    assert str(error.value) == MSG_NO_SUCH_NODE.format(node="n2")
    assert server.events == []
