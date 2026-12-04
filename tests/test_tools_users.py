"""Users and groups: create, update, delete, against an Access Server kept in
memory that inherits values the way the real one does."""

from __future__ import annotations

import json
import logging
import stat
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult
from fastmcp.exceptions import ToolError

from as_mcp_server import approval, tools_sessions, tools_users
from as_mcp_server.fresh_groups import FreshGroups
from as_mcp_server.outputs import DELIVERY_REMINDER
from as_mcp_server.server import build
from as_mcp_server.settings import Settings
from as_mcp_server.texts import (
    AUTO_MFA,
    AUTO_PASSWORD,
    MSG_AUTO_FRESH_GROUP,
    MSG_AUTO_LIMIT,
    MSG_BLOCK_OWN_GROUP,
    MSG_CANCELLED,
    MSG_CHANGED,
    MSG_GROUP_AND_REMOVE,
    MSG_IN_NO_GROUP,
    MSG_LOCKOUT,
    MSG_MFA_NOT_ALLOWED,
    MSG_NO_MFA_TO_RESET,
    MSG_NOT_DISCONNECTED,
    MSG_USE_BLOCK,
    MSG_USE_BLOCK_GROUP,
    NOTE_GROUP_MOVE,
    NOTE_MFA_RESET,
    NOTE_NO_SESSION,
    NOTE_PASSWORD_RESET,
    WARN_ACCESS_LIST_POOL,
    WARN_FRESH_GROUP,
    WARN_OWN_MFA,
    WARN_RECONNECT,
)
from as_mcp_server.tools_sessions import MSG_STILL_CONNECTED
from as_mcp_server.tools_users import (
    EFFECT_KNOWN_GROUP,
    FIELDS,
    MSG_NOTHING_TO_CHANGE,
    MSG_PASSWORD_NEEDS_LOCAL,
    NOTE_GROUP_LEFT,
    NOTE_KNOWN_GROUP,
    NOTE_NEW_GROUP,
    generate_password,
    userprop_body,
)
from as_mcp_server.writes import NOTE_LIVE, NOTE_USERPROP_CACHE
from tests.conftest import LOGIN, MODES, Router, call_tool
from tests.conftest import load_fixture as fixture
from tests.test_tools_sessions import approve_after

pytestmark = pytest.mark.usefixtures("clean_env")

SERVER = {
    "deny": (False, "implicit_default"),
    "deny_web": (False, "implicit_default"),
    "admin": (False, "implicit_default"),
    "autologin": (False, "implicit_default"),
    "auth_method": ("local", "configuration"),
    "totp": (False, "configuration"),
    "allow_password_change": (True, "configuration"),
    "allow_generate_profiles": (True, "default"),
    "reroute_gw": (True, "configuration"),
}
P = "/api"
USERS = ("POST", f"{P}/users/list")
CREATE = ("POST", f"{P}/users/create")
PASSWORD = ("POST", f"{P}/auth/password/change")
MFA = ("POST", f"{P}/userprop/mfa/generate-secret")
SECRET = "JBSWY3DPEHPK3PXP"
SET = ("POST", f"{P}/userprop/set")
DELETE = ("POST", f"{P}/users/delete")
PROFILES_DELETE = ("POST", f"{P}/profiles/delete-user")
DISCONNECT = ("POST", f"{P}/vpn/client/disconnect")
GROUP_CREATE = ("POST", f"{P}/groups/create")
GROUP_DELETE = ("POST", f"{P}/groups/delete")
WRITES = (
    CREATE,
    PASSWORD,
    MFA,
    SET,
    DELETE,
    PROFILES_DELETE,
    DISCONNECT,
    GROUP_CREATE,
    GROUP_DELETE,
)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch):
    approval._issued.clear()
    monkeypatch.setattr(tools_sessions, "POLL_SECONDS", 0)
    monkeypatch.setattr(tools_sessions, "SETTLE_POLLS", 3)
    yield
    approval._issued.clear()


def captured(name: str) -> httpx.Response:
    """A real answer of Access Server 3.2.4, from tests/fixtures."""
    status, body = fixture(name)
    if body is None:
        return httpx.Response(status)
    return httpx.Response(status, json=body)


class FakeServer:
    """Users and groups with own values; every other value is inherited from the
    group, then from the server, and reported with its source like the real API."""

    def __init__(self, tmp_path: Path, *, mode: str = "prompt", user: str = "openvpn"):
        self.tmp_path = tmp_path
        self.users: dict[str, dict[str, Any]] = {
            "openvpn": {"own": {"admin": True}, "group": None},
            "alice": {"own": {}, "group": "staff"},
            "bob": {"own": {"deny": False}, "group": None},
            "carol": {"own": {"totp": True, "admin": True}, "group": None},
        }
        self.groups: dict[str, dict[str, Any]] = {
            "staff": {"own": {"totp": False, "allow_password_change": False}},
            "admins": {"own": {"admin": True}},
            "blocked": {"own": {"deny": True}},
            "mfa": {"own": {"totp": True}},
        }
        self.server = dict(SERVER)
        self.passwords: dict[str, str] = {}
        self.profiles: dict[str, list[str]] = {"alice": ["11", "12"]}
        self.sessions: list[dict[str, Any]] = []
        # Owner -> networks of its own access list (allow, route).
        self.access: dict[str, list[str]] = {}
        self.access_reads = 0
        self.deaf: set[str] = set()
        self.fail: dict[tuple[str, str], Any] = {}
        self.events: list[str] = []
        self.restarted: str | None = "2026-09-09T20:47:29.403414Z"
        self.router = Router(
            {
                LOGIN: fixture("login_ok"),
                ("GET", f"{P}/server/info"): fixture("server_info"),
                USERS: self._users_list,
                ("POST", f"{P}/groups/list"): self._groups_list,
                CREATE: self._guarded(self._create),
                PASSWORD: self._guarded(self._password),
                MFA: self._guarded(self._mfa),
                SET: self._guarded(self._set),
                DELETE: self._guarded(self._delete),
                ("POST", f"{P}/profiles/list"): self._profiles_list,
                PROFILES_DELETE: self._guarded(self._profiles_delete),
                ("GET", f"{P}/vpn/status"): self._status,
                ("POST", f"{P}/userprop/access/list"): self._access_list,
                ("GET", f"{P}/server/status"): self._server_status,
                DISCONNECT: self._guarded(self._disconnect),
                GROUP_CREATE: self._guarded(self._group_create),
                GROUP_DELETE: self._guarded(self._group_delete),
            }
        )
        self.settings = Settings(
            url="https://as.example:943",
            user=user,
            password="write-test-password",
            config_dir=tmp_path,
            write_tools=True,
            approval=mode,  # type: ignore[arg-type]
        )
        self.mcp = build(self.settings, transport=self.router.transport())

    # --- records as the API reports them ---

    def _prop(self, own: dict, group: str | None, name: str) -> dict[str, Any]:
        if name in own:
            return {"value": own[name], "inherited": False}
        holder = self.groups.get(group) if group else None
        if holder is not None and name in holder["own"]:
            return {
                "value": holder["own"][name],
                "inherited": True,
                "inherited_source_type": "group",
                "inherited_source_name": group,
            }
        if name not in self.server:
            return {"inherited": True}
        value, source = self.server[name]
        return {"value": value, "inherited": True, "inherited_source_type": source}

    def user(self, name: str) -> dict[str, Any]:
        entry = self.users[name]
        record: dict[str, Any] = {
            field: self._prop(entry["own"], entry["group"], field) for field in FIELDS
        }
        record["name"] = name
        record["password_defined"] = name in self.passwords
        record["mfa_status"] = entry.get("mfa", "disabled")
        record["totp_locked"] = record["mfa_status"] == "enrolled"
        if entry["group"] is not None:
            record["group"] = entry["group"]
        return record

    def group(self, name: str, members: bool = False) -> dict[str, Any]:
        record: dict[str, Any] = {
            field: self._prop(self.groups[name]["own"], None, field) for field in FIELDS
        }
        record["name"] = name
        names = [n for n, entry in self.users.items() if entry["group"] == name]
        record["member_count"] = len(names)
        if members:
            record["members"] = names
        return record

    def value(self, name: str, field: str) -> Any:
        record = self.user(name) if name in self.users else self.group(name)
        return record[field]["value"]

    # --- routes ---

    def _guarded(self, handler: Any) -> Any:
        def route(request: httpx.Request) -> httpx.Response:
            key = (request.method, request.url.path)
            planned = self.fail.get(key)
            if isinstance(planned, list):
                planned = planned.pop(0) if planned else None
            if isinstance(planned, Exception):
                raise planned
            if planned is not None:
                return planned
            return handler(json.loads(request.content))

        return route

    def _page(self, body: dict, records: list[dict]) -> httpx.Response:
        offset, size = body.get("offset", 0), body.get("page_size", 100)
        page = records[offset : offset + size]
        return httpx.Response(200, json={"total": len(records), "profiles": page})

    def _users_list(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        names = list(self.users)
        if "users" in body:
            names = [name for name in names if name in body["users"]]
        group = body.get("filters", {}).get("group", {}).get("value")
        if group is not None:
            names = [name for name in names if self.users[name]["group"] == group]
        return self._page(body, [self.user(name) for name in names])

    def _access_list(self, request: httpx.Request) -> httpx.Response:
        self.access_reads += 1
        body = json.loads(request.content)
        kind = body["filters"]["object_type"]
        key = "username" if kind == "user" else "groupname"
        wanted = body.get("users" if kind == "user" else "groups", list(self.access))
        profiles = [
            {
                key: owner,
                "access_route": {
                    "type": "route",
                    "accept": True,
                    "subnet": {
                        "ipv6": False,
                        "netip": network.split("/")[0],
                        "prefix_length": int(network.split("/")[1]),
                        "service": [],
                    },
                },
                "type": "access_to_ipv4",
            }
            for owner in wanted
            for network in self.access.get(owner, [])
            if (owner in self.users) == (kind == "user")
        ]
        return httpx.Response(200, json={"profiles": profiles})

    def _groups_list(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        names = list(self.groups)
        if "groups" in body:
            names = [name for name in names if name in body["groups"]]
        members = body.get("enumerate_members", False)
        return self._page(body, [self.group(name, members) for name in names])

    def _create(self, body: dict) -> httpx.Response:
        name = body["name"]
        self.events.append(f"create {name}")
        if name in self.users or name in self.groups:
            return captured("error_user_exists_400")
        own = {k: v for k, v in body.items() if k not in ("name", "group")}
        self.users[name] = {"own": own, "group": body.get("group")}
        return captured("users_create_201")

    def _password(self, body: dict) -> httpx.Response:
        name = body["username"]
        self.events.append(f"password {name}")
        if self.user(name)["auth_method"]["value"] != "local":
            return captured("error_password_not_local_403")
        if not any(character in "-_" for character in body["new_password"]):
            return captured("error_password_policy_403")
        self.passwords[name] = body["new_password"]
        return captured("password_change_ok")

    def _mfa(self, body: dict) -> httpx.Response:
        name = body["username"]
        self.events.append(f"mfa {name}")
        # Measured: an unknown name gets a new user record.
        entry = self.users.setdefault(name, {"own": {}, "group": None})
        entry["mfa"] = "enrolled" if body.get("locked") else "pending"
        return httpx.Response(200, json={"totp_secret": SECRET})

    def _set(self, body: list[dict]) -> httpx.Response:
        for change in body:
            name = change["name"]
            self.events.append(f"set {name}")
            entry = self.users.get(name) or self.groups.get(name)
            if entry is None:
                return captured("error_userprop_missing_user_400")
            for key, value in change.items():
                if key == "name":
                    continue
                if key == "group":
                    entry["group"] = value
                elif value is None:
                    entry["own"].pop(key, None)
                else:
                    entry["own"][key] = value
        return httpx.Response(200, json=None)

    def _delete(self, body: dict) -> httpx.Response:
        (name,) = body["users"]
        self.events.append(f"delete {name}")
        if name not in self.users:
            return captured("error_users_delete_404")
        del self.users[name]
        return captured("users_delete_204")

    def _profiles_list(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        wanted = body.get("filters", {}).get("username", {}).get("value")
        found = [
            {"serial": serial, "username": name, "profile_type": "userlogin"}
            for name, serials in self.profiles.items()
            for serial in serials
            if wanted is None or name == wanted
        ]
        return self._page(body, found)

    def _profiles_delete(self, body: dict) -> httpx.Response:
        (name,) = body["users"]
        self.events.append(f"profiles {name}")
        if not self.profiles.pop(name, None):
            return httpx.Response(404, json={"reason": "not found"})
        return httpx.Response(200, json={"message": "The user profiles were deleted"})

    def _server_status(self, request: httpx.Request) -> httpx.Response:
        if self.restarted is None:
            return httpx.Response(500, json={"detail": "no status"})
        return httpx.Response(200, json={"last_restarted": self.restarted})

    def fresh(self, name: str) -> bool:
        groups = FreshGroups(self.tmp_path)
        return groups.has(self.settings.url, self.restarted, name)

    def _status(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"vpn_clients": self.sessions, "vpn_daemons": {}}
        )

    def _disconnect(self, body: dict) -> httpx.Response:
        (name,) = body["users"]
        self.events.append(f"disconnect {name}")
        if not any(s["username"] == name for s in self.sessions):
            return httpx.Response(
                404, json={"reason": "Some of the clients are missing"}
            )
        if name not in self.deaf:
            self.sessions = [s for s in self.sessions if s["username"] != name]
        return httpx.Response(200, json=None)

    def _group_create(self, body: dict) -> httpx.Response:
        name = body["name"]
        self.events.append(f"group {name}")
        if name in self.users or name in self.groups:
            return captured("error_group_exists_400")
        self.groups[name] = {"own": {k: v for k, v in body.items() if k != "name"}}
        return captured("groups_create_201")

    def _group_delete(self, body: dict) -> httpx.Response:
        (name,) = body["groups"]
        self.events.append(f"group-delete {name}")
        if name not in self.groups:
            return httpx.Response(404, json={"reason": "not found"})
        del self.groups[name]
        for entry in self.users.values():
            if entry["group"] == name:
                entry["group"] = None
        return captured("groups_delete_204")

    # --- helpers for tests ---

    def connect(self, name: str, client_id: int = 0) -> None:
        self.sessions.append(
            {
                "daemon_id": "openvpn_1",
                "client_id": client_id,
                "username": name,
                "connected_since": f"2026-11-14T10:00:0{client_id}Z",
            }
        )

    async def call(self, tool: str, args: dict[str, Any], **options: Any) -> Any:
        return await call_tool(self.mcp, tool, args, **options)

    def sent(self, route: tuple[str, str]) -> list[Any]:
        return [json.loads(r.content) for r in self.router.sent(*route)]

    def written(self) -> list[tuple[str, str]]:
        """Every request that changes the server, in order."""
        return [
            (r.method, r.url.path)
            for r in self.router.requests
            if (r.method, r.url.path) in WRITES
        ]

    def audit(self) -> list[dict[str, Any]]:
        path = self.tmp_path / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text("utf-8").splitlines()]

    def files(self) -> list[Path]:
        folder = self.tmp_path / "output"
        return sorted(folder.iterdir()) if folder.is_dir() else []


def only(result: dict[str, Any]) -> dict[str, Any]:
    (item,) = result["items"]
    return item


async def schema(tool: str) -> dict[str, Any]:
    mcp = build(
        Settings(url="https://as.example:943", user="u", password="p", write_tools=True)
    )
    async with Client(mcp) as client:
        tools = {t.name: t.input_schema for t in await client.list_tools()}
    return tools[tool]


# --- pure helpers -----------------------------------------------------------------


def test_the_userprop_body_sets_changes_and_nulls_resets() -> None:
    assert userprop_body("alice", {"deny_web": True}, ["totp"]) == [
        {"name": "alice", "deny_web": True, "totp": None}
    ]


def test_a_generated_password_always_has_what_access_server_asks_for() -> None:
    seen = {generate_password() for _ in range(300)}
    assert len(seen) == 300
    for password in seen:
        assert len(password) >= 20
        assert any(c.isdigit() for c in password)
        assert any(c.isupper() for c in password)
        assert any(c.islower() for c in password)
        assert any(c in "-_" for c in password)
        assert password.isascii() and password.isprintable() and " " not in password


def test_a_token_without_a_symbol_is_thrown_away(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tokens = iter(
        ["abcdefghijklmnopqrstuvwxyzABCD12", "abcdefghijklmnop-rstuvwxyzABCD12"]
    )
    monkeypatch.setattr(
        tools_users.stdlib_secrets, "token_urlsafe", lambda size: next(tokens)
    )
    assert generate_password() == "abcdefghijklmnop-rstuvwxyzABCD12"


# --- create_user ------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
async def test_a_generated_password_goes_to_a_file_and_never_to_the_model(
    tmp_path: Path, mode: str, caplog: pytest.LogCaptureFixture
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    with caplog.at_level(logging.DEBUG):
        result = await server.call(
            "create_user",
            {"users": [{"username": "dave", "generate_password": True}]},
            mode=mode,
            seen=seen,
        )
    (sent,) = server.sent(PASSWORD)
    password = sent["new_password"]
    assert sent == {"username": "dave", "new_password": password}
    assert len(password) >= 20
    item = only(result)
    assert item["outcome"] == "done" and item["reminder"] == DELIVERY_REMINDER
    path = Path(item["path"])
    assert path.read_text("utf-8") == password + "\n"
    assert path.parent == tmp_path / "output" and "-password-dave" in path.name
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert item["after"]["password_defined"] is True
    audit = (tmp_path / "audit.jsonl").read_text("utf-8")
    for place in (json.dumps(result), "\n".join(seen), audit, caplog.text):
        assert password not in place
    assert "a generated password is saved to a file" in seen[0]
    assert server.events == ["create dave", "password dave"]
    assert result["notes"] == [NOTE_LIVE]


async def test_the_tool_schema_has_no_password_parameter() -> None:
    for tool in tools_users.TOOLS:
        text = json.dumps(await schema(tool))
        assert '"password"' not in text and "new_password" not in text, tool
    item = (await schema("create_user"))["properties"]["users"]["items"]["properties"]
    assert set(item) == {
        "username",
        "group",
        "admin",
        "auth_method",
        "deny",
        "generate_password",
    }


async def test_a_new_user_item_is_named_by_username(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    await server.call("create_user", {"users": [{"username": "dave"}]})
    assert server.sent(CREATE) == [{"name": "dave"}]
    with pytest.raises(ToolError):
        await server.call("create_user", {"users": [{"name": "erin"}]})
    assert "erin" not in server.users


async def test_a_user_is_created_with_what_was_asked_and_nothing_else(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "create_user",
        {
            "users": [
                {"username": "dave", "group": "staff", "auth_method": "pam"},
                {"username": "erin", "deny": True},
            ]
        },
        seen=seen,
    )
    assert server.sent(CREATE) == [
        {"name": "dave", "group": "staff", "auth_method": "pam"},
        {"name": "erin", "deny": True},
    ]
    assert server.sent(PASSWORD) == []
    dave, erin = result["items"]
    assert dave["before"] == {
        "exists": False,
        "group_state": {
            **{name: value for name, (value, _) in SERVER.items()},
            "allow_password_change": False,
        },
    }
    assert dave["after"]["group"] == "staff" and dave["after"]["auth_method"] == "pam"
    assert dave["after"]["own"] == ["auth_method"]
    assert dave["after"]["allow_password_change"] is False  # from the group
    assert erin["after"]["deny"] is True and erin["after"]["password_defined"] is False
    text = seen[0]
    assert "Action: Create user (2 items)" in text
    assert "    group: (not set) -> staff" in text
    assert "    auth_method: (not set) -> pam" in text
    assert "    also: the user is created blocked" in text
    assert text.count("also: no password is set") == 2
    assert [line["outcome"] for line in server.audit()] == ["applied", "applied"]
    assert len({line["batch_id"] for line in server.audit()}) == 1


@pytest.mark.parametrize(
    ("item", "message"),
    [
        ({"username": "alice"}, "alice is the name of an existing user"),
        ({"username": "staff"}, "staff is the name of an existing group"),
        ({"username": "__DEFAULT__"}, "__DEFAULT__ is the server's default record"),
        ({"username": " dave"}, "starts or ends with a space"),
        ({"username": "da\nve"}, "line break, a double space or an invisible"),
        ({"username": "da" + chr(0x202E) + "ve"}, "invisible character"),
        ({"username": "dave", "group": "nobody"}, "There is no group named nobody"),
        ({"username": "dave", "group": "bob"}, "bob is a user, not a group"),
    ],
)
async def test_a_bad_new_user_refuses_the_whole_call(
    tmp_path: Path, item: dict, message: str
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match=message):
        await server.call("create_user", {"users": [{"username": "fine"}, item]})
    assert server.written() == [] and "fine" not in server.users
    assert [line["outcome"] for line in server.audit()] == ["failed", "failed"]


@pytest.mark.parametrize("name", ["", "x" * 129])
async def test_a_new_user_name_of_a_wrong_length_is_refused_in_our_own_words(
    tmp_path: Path, name: str
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match="Refused: a user name has 1 to 128 char"):
        await server.call("create_user", {"users": [{"username": name}]})
    assert server.written() == []


@pytest.mark.parametrize("name", ["", "x" * 129])
async def test_a_new_group_name_of_a_wrong_length_is_refused_in_our_own_words(
    tmp_path: Path, name: str
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match="Refused: a group name has 1 to 128 char"):
        await server.call("create_group", {"name": name})
    assert server.written() == []


async def test_a_name_that_differs_only_in_case_is_created_with_a_warning(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "create_user", {"users": [{"username": "Alice"}]}, seen=seen
    )
    assert only(result)["outcome"] == "done" and "Alice" in server.users
    assert "a user named alice exists already" in seen[0]


async def test_creating_an_admin_is_refused_in_auto_mode(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError) as error:
        await server.call(
            "create_user", {"users": [{"username": "dave", "admin": True}]}
        )
    assert str(error.value) == MSG_AUTO_LIMIT.format(
        reason="user dave would become an administrator"
    )
    assert server.written() == []
    assert server.audit()[0]["outcome"] == "refused_auto_limit"


async def test_creating_a_user_with_another_method_is_refused_in_auto_mode(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError) as error:
        await server.call(
            "create_user", {"users": [{"username": "dave", "auth_method": "ldap"}]}
        )
    assert str(error.value) == MSG_AUTO_LIMIT.format(
        reason="user dave would be created with the authentication method ldap"
    )
    assert server.written() == []
    assert server.audit()[0]["outcome"] == "refused_auto_limit"
    # The method the user would get anyway changes nothing, and a person may
    # approve another one.
    same = await server.call(
        "create_user", {"users": [{"username": "dave", "auth_method": "local"}]}
    )
    assert only(same)["outcome"] == "done"
    prompt = FakeServer(tmp_path / "prompt")
    asked = await prompt.call(
        "create_user", {"users": [{"username": "erin", "auth_method": "ldap"}]}
    )
    assert only(asked)["outcome"] == "done"


async def test_creating_a_user_in_an_admin_group_is_refused_in_auto_mode(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError, match="user dave would become an administrator"):
        await server.call(
            "create_user", {"users": [{"username": "dave", "group": "admins"}]}
        )
    assert server.written() == []
    # A person approving may do it, and the preview says what the group gives.
    prompt = FakeServer(tmp_path / "prompt")
    seen: list[str] = []
    await prompt.call(
        "create_user", {"users": [{"username": "dave", "group": "admins"}]}, seen=seen
    )
    assert "    admin: (not set) -> true" in seen[0]
    assert prompt.sent(CREATE) == [{"name": "dave", "group": "admins"}]


async def test_a_plain_user_is_created_in_auto_mode(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    result = await server.call(
        "create_user",
        {"users": [{"username": "dave", "group": "staff", "generate_password": True}]},
        answer="none",
    )
    assert only(result)["outcome"] == "done" and result["approval"] == "auto"
    assert "dave" in server.passwords


async def test_a_password_is_refused_for_a_user_that_would_not_sign_in_locally(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.groups["staff"]["own"]["auth_method"] = "ldap"
    for item in (
        {"username": "dave", "auth_method": "radius", "generate_password": True},
        {"username": "dave", "group": "staff", "generate_password": True},
    ):
        with pytest.raises(ToolError, match=r"would use (radius|ldap)"):
            await server.call("create_user", {"users": [item]})
    assert server.written() == [] and server.files() == []


async def test_a_failed_password_change_removes_the_file_and_reports_partial(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.fail[PASSWORD] = httpx.Response(403, json={"reason": "policy says no"})
    result = await server.call(
        "create_user",
        {
            "users": [
                {"username": "dave", "generate_password": True},
                {"username": "erin"},
            ]
        },
    )
    dave, erin = result["items"]
    assert dave["outcome"] == "partial"
    assert (
        "password was not set" in dave["detail"] and "policy says no" in dave["detail"]
    )
    assert dave["detail"].endswith("(done: user created)")
    assert "path" not in dave and server.files() == []
    assert dave["after"]["password_defined"] is False
    assert erin["outcome"] == "not attempted" and "erin" not in server.users
    assert [line["outcome"] for line in server.audit()] == ["partial"]


async def test_a_password_change_that_times_out_keeps_the_file_and_is_partial(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.fail[PASSWORD] = httpx.ReadTimeout("slow")
    result = await server.call(
        "create_user", {"users": [{"username": "dave", "generate_password": True}]}
    )
    item = only(result)
    assert item["outcome"] == "partial"
    assert "the password in the file may or may not be set" in item["detail"]
    (path,) = server.files()
    assert item["path"] == str(path) and item["reminder"] == DELIVERY_REMINDER
    assert len(server.sent(PASSWORD)) == 1  # never repeated


async def test_a_password_file_that_cannot_be_written_sets_no_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = FakeServer(tmp_path)

    def refuse(*args: Any, **kwargs: Any) -> Path:
        raise tools_users.OutputError("Cannot write to the output folder: disk full.")

    monkeypatch.setattr(tools_users, "write_secret_file", refuse)
    result = await server.call(
        "create_user", {"users": [{"username": "dave", "generate_password": True}]}
    )
    item = only(result)
    assert item["outcome"] == "partial" and "no password was set" in item["detail"]
    assert server.sent(PASSWORD) == [] and "dave" in server.users


async def test_the_output_folder_is_probed_only_when_a_password_is_generated(
    tmp_path: Path,
) -> None:
    (tmp_path / "output").write_text("a file where the folder should be")
    server = FakeServer(tmp_path)
    result = await server.call("create_user", {"users": [{"username": "dave"}]})
    assert only(result)["outcome"] == "done"
    with pytest.raises(ToolError, match="Cannot write to the output folder"):
        await server.call(
            "create_user", {"users": [{"username": "erin", "generate_password": True}]}
        )
    assert "erin" not in server.users


async def test_a_declined_create_writes_nothing(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call(
            "create_user",
            {"users": [{"username": "dave", "generate_password": True}]},
            answer="decline",
        )
    assert str(error.value) == MSG_CANCELLED
    assert server.written() == [] and server.files() == []


async def test_a_user_created_by_someone_else_during_the_prompt_is_not_overwritten(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)

    def taken() -> None:
        server.users["dave"] = {"own": {}, "group": None}

    result = await approve_after(
        server, taken, "create_user", {"users": [{"username": "dave"}]}
    )
    item = only(result)
    assert item["outcome"] == "failed"
    assert "dave is the name of an existing user" in item["detail"]
    assert server.sent(CREATE) == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "tool, args",
    [
        ("create_user", {"users": [{"username": "dave"}]}),
        ("create_group", {"name": "crew"}),
    ],
)
async def test_a_server_default_that_changes_during_the_prompt_is_a_changed_state(
    tmp_path: Path, mode: str, tool: str, args: dict[str, Any]
) -> None:
    # Security review MCP-04: the question showed admin false, the server default
    # became true before the answer, and the new record was an administrator.
    server = FakeServer(tmp_path)
    seen: list[str] = []

    def everyone_is_an_admin() -> None:
        seen.append("asked")
        server.server["admin"] = (True, "configuration")

    with pytest.raises(ToolError) as error:
        await approve_after(server, everyone_is_an_admin, tool, args, mode=mode)
    assert seen == ["asked"]
    assert str(error.value) == MSG_CHANGED and server.written() == []
    (line,) = server.audit()
    assert line["tool"] == tool and line["outcome"] == "refused_changed"


# --- update_user ------------------------------------------------------------------


async def test_null_and_omitted_fields_are_not_sent(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice"], "deny_web": True}, seen=seen
    )
    assert server.sent(SET) == [[{"name": "alice", "deny_web": True}]]
    item = only(result)
    assert item["outcome"] == "done"
    assert item["before"]["deny_web"] is False and item["after"]["deny_web"] is True
    assert item["after"]["own"] == ["deny_web"]
    assert "    deny_web: false -> true" in seen[0]
    assert "totp" not in seen[0] and "group:" not in seen[0]
    assert result["notes"] == [NOTE_USERPROP_CACHE]
    await server.call(
        "update_user",
        {"usernames": ["alice"], "deny_web": None, "totp": True, "group": None},
    )
    assert server.sent(SET)[1] == [{"name": "alice", "totp": True}]


async def test_update_user_refuses_deny_true_and_points_to_block_user(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call("update_user", {"usernames": ["alice"], "deny": True})
    assert str(error.value) == MSG_USE_BLOCK
    assert server.router.sent(*SET) == [] and server.router.sent(*USERS) == []
    server.users["alice"]["own"]["deny"] = True
    result = await server.call("update_user", {"usernames": ["alice"], "deny": False})
    assert server.sent(SET) == [[{"name": "alice", "deny": False}]]
    assert only(result)["after"]["deny"] is False


async def test_a_call_that_changes_nothing_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for args in (
        {"usernames": ["alice"]},
        {"usernames": ["alice"], "reset_to_inherited": []},
    ):
        with pytest.raises(ToolError) as error:
            await server.call("update_user", args)
        assert str(error.value) == MSG_NOTHING_TO_CHANGE
    with pytest.raises(ToolError) as error:
        await server.call("update_group", {"name": "staff"})
    assert str(error.value) == MSG_NOTHING_TO_CHANGE
    assert server.router.sent(*USERS) == []


async def test_a_field_both_set_and_reset_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match="totp is both set and reset"):
        await server.call(
            "update_user",
            {"usernames": ["alice"], "totp": True, "reset_to_inherited": ["totp"]},
        )
    with pytest.raises(ToolError, match="admin is both set and reset"):
        await server.call(
            "update_group",
            {"name": "staff", "admin": False, "reset_to_inherited": ["admin"]},
        )
    assert server.written() == []


async def test_reset_to_inherited_sends_null_and_previews_the_inherited_value(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["alice"]["own"]["totp"] = True
    seen: list[str] = []
    result = await server.call(
        "update_user",
        {"usernames": ["alice"], "reset_to_inherited": ["totp", "totp"]},
        seen=seen,
    )
    assert server.sent(SET) == [[{"name": "alice", "totp": None}]]
    assert "    totp: true -> inherited (staff value: false)" in seen[0]
    item = only(result)
    assert item["before"]["own"] == ["totp"] and item["after"]["own"] == []
    assert item["after"]["totp"] is False


async def test_a_reset_of_allow_password_change_previews_the_group_value(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["alice"]["own"]["allow_password_change"] = True
    server.users["bob"]["own"]["allow_password_change"] = False
    seen: list[str] = []
    await server.call(
        "update_user",
        {
            "usernames": ["alice", "bob"],
            "reset_to_inherited": ["allow_password_change"],
        },
        seen=seen,
    )
    text = seen[0]
    assert "allow_password_change: true -> inherited (staff value: false)" in text
    assert "allow_password_change: false -> inherited (server-wide value: true)" in text
    assert server.value("alice", "allow_password_change") is False
    assert server.value("bob", "allow_password_change") is True


async def test_a_reset_with_an_unknown_server_wide_value_is_previewed_as_unknown(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    # Every record sets the field itself, so nobody shows what the server would give.
    for entry in (*server.users.values(), *server.groups.values()):
        entry["own"]["allow_generate_profiles"] = False
    seen: list[str] = []
    result = await server.call(
        "update_user",
        {"usernames": ["bob"], "reset_to_inherited": ["allow_generate_profiles"]},
        seen=seen,
    )
    assert (
        "allow_generate_profiles: false -> inherited (server-wide value unknown)"
        in seen[0]
    )
    assert only(result)["outcome"] == "done"
    assert server.value("bob", "allow_generate_profiles") is True


async def test_reroute_gw_takes_the_three_words_and_no_boolean(tmp_path: Path) -> None:
    for tool in ("update_user", "create_group", "update_group"):
        prop = (await schema(tool))["properties"]["reroute_gw"]
        assert json.dumps(prop).count('"disable", "dns_only", "global"') == 1, tool
    server = FakeServer(tmp_path)
    for bad in (True, "full"):
        with pytest.raises(ToolError):
            await server.call(
                "update_user", {"usernames": ["alice"], "reroute_gw": bad}
            )
    assert server.written() == []


async def test_the_reroute_gw_description_says_global_follows_the_server_setting() -> (
    None
):
    for tool in ("update_user", "create_group", "update_group"):
        description = (await schema(tool))["properties"]["reroute_gw"]["description"]
        assert "vpn.client.routing.reroute_gw" in description, tool
        assert "not the same as" in description, tool


async def test_an_inherited_reroute_gw_of_true_set_to_global_is_not_a_verify_mismatch(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["bob"], "reroute_gw": "global"}, seen=seen
    )
    item = only(result)
    assert item["outcome"] == "done" and item["detail"] is None
    assert (
        item["before"]["reroute_gw"] is True and item["after"]["reroute_gw"] == "global"
    )
    assert "    reroute_gw: true -> global" in seen[0]
    seen.clear()
    await server.call(
        "update_user",
        {"usernames": ["bob"], "reset_to_inherited": ["reroute_gw"]},
        seen=seen,
    )
    assert "reroute_gw: global -> inherited (server-wide value: true)" in seen[0]
    assert server.value("bob", "reroute_gw") is True


async def test_group_cannot_be_reset_and_script_fields_are_not_parameters() -> None:
    for tool in ("update_user", "update_group"):
        properties = (await schema(tool))["properties"]
        reset = json.dumps(properties["reset_to_inherited"])
        assert '"group"' not in reset and '"reroute_gw"' in reset
        for name in properties:
            assert not name.startswith("cli_script") and name not in (
                "cc_commands",
                "totp_secret",
                "password",
                "bypass_subnets",
                "password_strength",
            )
    assert "group" not in (await schema("update_group"))["properties"]
    assert "group" not in (await schema("create_group"))["properties"]


async def test_a_move_to_another_group_shows_everything_that_changes(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice"], "group": "mfa"}, seen=seen
    )
    assert server.sent(SET) == [[{"name": "alice", "group": "mfa"}]]
    text = seen[0]
    assert "    group: staff -> mfa" in text
    assert "    totp: false -> true" in text
    assert "    allow_password_change: false -> true" in text
    assert "deny:" not in text
    item = only(result)
    assert item["after"]["group"] == "mfa" and item["after"]["totp"] is True
    # A group that is not new, a user who is not connected: nothing to warn about.
    assert "also:" not in text and "warnings" not in item
    assert result["notes"] == [f"{NOTE_USERPROP_CACHE} {NOTE_GROUP_MOVE}"]


@pytest.mark.parametrize(
    ("group", "message"),
    [
        ("nobody", "There is no group named nobody"),
        ("bob", "bob is a user, not a group"),
        ("__DEFAULT__", "__DEFAULT__ is the server's default record"),
    ],
)
async def test_a_move_into_something_that_is_not_a_group_is_refused(
    tmp_path: Path, group: str, message: str
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match=message):
        await server.call("update_user", {"usernames": ["alice"], "group": group})
    assert server.written() == []


async def test_a_move_into_a_deny_group_names_the_connected_user_as_not_disconnected(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice", "carol"], "group": "blocked"}, seen=seen
    )
    line = MSG_NOT_DISCONNECTED.format(name="alice")
    # Two items: what needs attention heads the question.
    assert seen[0].splitlines()[2:4] == [
        "1 of 2 items need attention",
        f"Warning: alice: {line}",
    ]
    assert "also:" not in seen[0]
    assert "    deny: false -> true" in seen[0]
    alice, carol = result["items"]
    assert alice["outcome"] == "done" and alice["warnings"] == [line]
    # Sessions come and go by themselves: they are not part of the approved state.
    assert "sessions" not in alice["before"]
    assert "warnings" not in carol  # blocked too, no session
    assert MSG_NOT_DISCONNECTED.format(name="carol") not in seen[0]
    assert server.sent(DISCONNECT) == []  # update_user never disconnects
    # bob sets deny=false himself, so the group's block does not reach him
    server.connect("bob", 1)
    seen.clear()
    result = await server.call(
        "update_user", {"usernames": ["bob"], "group": "blocked"}, seen=seen
    )
    assert seen[0].count("also:") == 1
    assert only(result)["warnings"] == [WARN_RECONNECT.format(name="bob")]


async def test_resetting_deny_to_an_inherited_true_names_the_connected_user(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["bob"]["group"] = "blocked"
    server.connect("bob")
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["bob"], "reset_to_inherited": ["deny"]}, seen=seen
    )
    line = MSG_NOT_DISCONNECTED.format(name="bob")
    assert "deny: false -> inherited (blocked value: true)" in seen[0]
    assert f"also: {line}" in seen[0]
    assert only(result)["warnings"] == [line]
    assert server.value("bob", "deny") is True


async def test_a_session_that_begins_during_the_prompt_is_named_after_the_write(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    result = await approve_after(
        server,
        lambda: server.connect("alice"),
        "update_user",
        {"usernames": ["alice"], "group": "blocked"},
    )
    item = only(result)
    assert item["outcome"] == "done"
    assert item["warnings"] == [MSG_NOT_DISCONNECTED.format(name="alice")]


async def test_a_session_that_ended_during_the_prompt_is_no_longer_named(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    seen: list[str] = []

    async def handler(message, response_type, params, context):
        seen.append(message)
        server.sessions.clear()
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    async with Client(server.mcp, mode="legacy", elicitation_handler=handler) as client:
        result = (
            await client.call_tool(
                "update_user", {"usernames": ["alice"], "group": "blocked"}
            )
        ).structured_content
    assert MSG_NOT_DISCONNECTED.format(name="alice") in seen[0]
    assert only(result)["outcome"] == "done"
    assert "warnings" not in only(result)


async def test_warnings_fall_back_to_the_preview_when_sessions_cannot_be_read_again(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    status = ("GET", f"{P}/vpn/status")
    good = server.router.routes[status][0]
    answers = iter([good, good])  # the read before the prompt and the re-read

    def flaky(request: httpx.Request) -> httpx.Response:
        handler = next(answers, None)
        if handler is None:
            return httpx.Response(500, json={"reason": "busy"})
        return handler(request)

    server.router.routes[status] = [flaky]
    result = await server.call(
        "update_user", {"usernames": ["alice"], "group": "blocked"}
    )
    item = only(result)
    assert item["outcome"] == "done"
    assert item["warnings"] == [MSG_NOT_DISCONNECTED.format(name="alice")]


async def test_a_group_that_changes_during_the_prompt_is_a_changed_state(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)

    def block_the_group() -> None:
        server.groups["mfa"]["own"]["deny"] = True

    with pytest.raises(ToolError) as error:
        await approve_after(
            server,
            block_the_group,
            "update_user",
            {"usernames": ["alice"], "group": "mfa"},
        )
    assert str(error.value) == MSG_CHANGED and server.sent(SET) == []


async def test_resetting_mfa_to_an_off_group_value_is_refused_in_auto_mode(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    server.users["alice"]["own"]["totp"] = True
    with pytest.raises(ToolError, match="MFA would be switched off for user alice"):
        await server.call(
            "update_user", {"usernames": ["alice"], "reset_to_inherited": ["totp"]}
        )
    server.users["dave"] = {"own": {}, "group": "mfa"}
    with pytest.raises(ToolError, match="MFA would be switched off for user dave"):
        await server.call("update_user", {"usernames": ["dave"], "group": "staff"})
    # carol sets totp herself, so the move does not touch it
    assert (
        only(
            await server.call("update_user", {"usernames": ["carol"], "group": "staff"})
        )["outcome"]
        == "done"
    )
    assert server.sent(SET) == [[{"name": "carol", "group": "staff"}]]


@pytest.mark.parametrize(
    ("args", "reason"),
    [
        ({"admin": True}, "user alice would become an administrator"),
        ({"group": "admins"}, "user alice would become an administrator"),
        ({"autologin": True}, "autologin would be switched on for user alice"),
        (
            {"auth_method": "pam"},
            "the authentication method of user alice would change",
        ),
    ],
)
async def test_what_auto_mode_never_does_to_a_user(
    tmp_path: Path, args: dict, reason: str
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError) as error:
        await server.call("update_user", {"usernames": ["alice", "bob"], **args})
    assert str(error.value) == MSG_AUTO_LIMIT.format(reason=reason)
    assert server.written() == []
    assert {line["outcome"] for line in server.audit()} == {"refused_auto_limit"}


async def test_auto_mode_makes_a_harmless_change_without_asking(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    result = await server.call(
        "update_user",
        {"usernames": ["alice"], "totp": True, "allow_generate_profiles": False},
        answer="none",
    )
    assert only(result)["outcome"] == "done"
    assert server.sent(SET) == [
        [{"name": "alice", "totp": True, "allow_generate_profiles": False}]
    ]


async def test_moving_the_own_account_to_another_group_is_refused(
    tmp_path: Path,
) -> None:
    for mode in ("prompt", "auto"):
        server = FakeServer(tmp_path / mode, mode=mode)
        with pytest.raises(ToolError) as error:
            await server.call(
                "update_user", {"usernames": ["openvpn"], "group": "staff"}
            )
        assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
        assert server.written() == []
        assert server.audit()[0]["outcome"] == "refused_lockout"


async def test_removing_admin_from_the_own_account_is_refused_also_through_reset(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    for args in (
        {"admin": False},
        {"reset_to_inherited": ["admin"]},
        {"deny_web": True},
        {"auth_method": "ldap"},
        {"usernames": ["alice", "OpenVPN"], "admin": False},
    ):
        with pytest.raises(ToolError) as error:
            await server.call("update_user", {"usernames": ["openvpn"], **args})
        assert str(error.value) in (
            MSG_LOCKOUT.format(name="openvpn"),
            "There is no user named OpenVPN on this Access Server (names are "
            "case-sensitive).",
        )
    assert server.written() == []
    # A change that keeps the account working is made.
    result = await server.call(
        "update_user", {"usernames": ["openvpn"], "allow_generate_profiles": False}
    )
    assert only(result)["outcome"] == "done"


async def test_mfa_for_the_own_account_is_asked_with_a_warning(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["openvpn"], "totp": True}, seen=seen
    )
    assert only(result)["outcome"] == "done"
    warning = WARN_OWN_MFA.format(name="openvpn")
    assert f"Warning: {warning}" in seen[0]
    assert warning in result["notes"]
    # Someone else's MFA carries no such warning.
    seen.clear()
    result = await server.call(
        "update_user", {"usernames": ["alice"], "totp": True}, seen=seen
    )
    assert "signs in with" not in seen[0]


async def test_mfa_for_the_own_account_is_refused_in_auto_mode(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_user", {"usernames": ["openvpn"], "totp": True}, answer="none"
        )
    assert str(error.value) == MSG_AUTO_LIMIT.format(
        reason="MFA would be switched on for the account as-mcp-server signs in "
        "with (openvpn); its next sign-in needs a code from a person"
    )
    assert server.written() == []
    assert server.audit()[0]["outcome"] == "refused_auto_limit"


@pytest.mark.parametrize("mode", MODES)
async def test_a_member_who_joins_the_group_during_the_prompt_is_a_changed_state(
    tmp_path: Path, mode: str
) -> None:
    # Security review MCP-05: bob joined while the question was open and got the
    # administrator rights that the question showed for a group without him.
    server = FakeServer(tmp_path)

    def bob_joins() -> None:
        server.users["bob"]["group"] = "mfa"

    with pytest.raises(ToolError) as error:
        await approve_after(
            server, bob_joins, "update_group", {"name": "mfa", "admin": True}, mode=mode
        )
    assert str(error.value) == MSG_CHANGED and server.sent(SET) == []


@pytest.mark.parametrize("mode", MODES)
async def test_the_own_account_that_joins_the_group_during_the_prompt_is_not_locked_out(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)

    def the_own_account_joins() -> None:
        server.users["openvpn"]["group"] = "mfa"

    with pytest.raises(ToolError) as error:
        await approve_after(
            server,
            the_own_account_joins,
            "update_group",
            {"name": "mfa", "deny_web": True},
            mode=mode,
        )
    # The second call of the newer protocol plans again and meets the lockout guard.
    expected = MSG_CHANGED if mode == "legacy" else MSG_LOCKOUT.format(name="openvpn")
    assert str(error.value) == expected and server.sent(SET) == []


@pytest.mark.parametrize("mode", MODES)
async def test_an_own_value_the_own_account_loses_during_the_prompt_is_not_a_lockout(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)
    server.users["openvpn"] = {
        "own": {"admin": True, "deny_web": False},
        "group": "mfa",
    }

    def the_own_value_is_removed() -> None:
        del server.users["openvpn"]["own"]["deny_web"]

    with pytest.raises(ToolError) as error:
        await approve_after(
            server,
            the_own_value_is_removed,
            "update_group",
            {"name": "mfa", "deny_web": True},
            mode=mode,
        )
    # The second call of the newer protocol plans again and meets the lockout guard.
    expected = MSG_CHANGED if mode == "legacy" else MSG_LOCKOUT.format(name="openvpn")
    assert str(error.value) == expected and server.sent(SET) == []


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("tool", "args", "refused"),
    [
        ("block_group", {"names": ["staff"]}, "MSG_BLOCK_OWN_GROUP"),
        ("delete_group", {"name": "staff"}, "MSG_LOCKOUT"),
    ],
)
async def test_the_own_account_that_joins_a_group_during_the_prompt_keeps_its_group(
    tmp_path: Path, mode: str, tool: str, args: dict, refused: str
) -> None:
    server = FakeServer(tmp_path)

    def the_own_account_joins() -> None:
        server.users["openvpn"]["group"] = "staff"

    with pytest.raises(ToolError) as error:
        await approve_after(server, the_own_account_joins, tool, args, mode=mode)
    again = {
        "MSG_BLOCK_OWN_GROUP": MSG_BLOCK_OWN_GROUP.format(
            name="openvpn", group="staff"
        ),
        "MSG_LOCKOUT": MSG_LOCKOUT.format(name="openvpn"),
    }[refused]
    assert str(error.value) == (MSG_CHANGED if mode == "legacy" else again)
    assert server.sent(SET) == [] and "staff" in server.groups


async def test_mfa_through_the_own_group_is_refused_in_auto_and_warned_in_prompt(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path / "auto", mode="auto")
    server.users["openvpn"]["group"] = "staff"
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_group", {"name": "staff", "totp": True}, answer="none"
        )
    assert "signs in with (openvpn)" in str(error.value)
    assert server.written() == []

    server = FakeServer(tmp_path / "prompt")
    server.users["openvpn"]["group"] = "staff"
    seen: list[str] = []
    result = await server.call(
        "update_group", {"name": "staff", "totp": True}, seen=seen
    )
    assert only(result)["outcome"] == "done"
    assert WARN_OWN_MFA.format(name="openvpn") in seen[0]


async def test_a_group_name_as_a_user_target_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for tool, args in (
        ("delete_user", {"usernames": ["staff"]}),
        ("update_user", {"usernames": ["staff"], "totp": True}),
    ):
        with pytest.raises(ToolError) as error:
            await server.call(tool, args)
        assert str(error.value) == "staff is a group, not a user."
    assert server.written() == [] and "staff" in server.groups


async def test_the_default_record_is_refused_as_a_target(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for tool, args in (
        ("delete_user", {"usernames": ["__DEFAULT__"]}),
        ("update_user", {"usernames": ["__DEFAULT__"], "totp": True}),
        ("update_group", {"name": "__DEFAULT__", "totp": True}),
        ("delete_group", {"name": "__DEFAULT__"}),
        ("create_group", {"name": "__DEFAULT__"}),
    ):
        with pytest.raises(
            ToolError, match="__DEFAULT__ is the server's default record"
        ):
            await server.call(tool, args)
    assert server.written() == []


async def test_a_user_in_a_group_that_does_not_exist_can_still_be_changed(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["bob"]["group"] = "ghost-group"
    server.users["bob"]["own"]["totp"] = True
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["bob"], "reset_to_inherited": ["totp"]}, seen=seen
    )
    item = only(result)
    assert item["outcome"] == "done" and item["after"]["group"] == "ghost-group"
    assert "totp: true -> inherited (server-wide value: false)" in seen[0]
    assert "group_state" not in item["before"]


async def test_a_write_the_server_does_not_keep_is_partial(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.fail[SET] = httpx.Response(200, json=None)  # answers yes, stores nothing
    result = await server.call("update_user", {"usernames": ["alice"], "totp": True})
    item = only(result)
    assert item["outcome"] == "partial"
    assert "Access Server does not show totp as written" in item["detail"]


async def test_one_change_for_twenty_users_is_one_approval_and_twenty_audit_lines(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    names = [f"user{number:02d}" for number in range(20)]
    for name in names:
        server.users[name] = {"own": {}, "group": None}
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": names, "allow_generate_profiles": False}, seen=seen
    )
    assert len(seen) == 1 and "Action: Update user (20 items)" in seen[0]
    assert [item["outcome"] for item in result["items"]] == ["done"] * 20
    lines = server.audit()
    assert [line["target"] for line in lines] == names
    assert {line["outcome"] for line in lines} == {"applied"}
    assert len({line["batch_id"] for line in lines}) == 1 and lines[0]["batch_id"]
    assert len(server.sent(SET)) == 20  # one request per user, in order


# --- delete_user ------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
async def test_delete_removes_profiles_then_the_user_then_disconnects(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    seen: list[str] = []
    result = await server.call(
        "delete_user", {"usernames": ["alice"]}, mode=mode, seen=seen
    )
    assert server.events == ["profiles alice", "delete alice", "disconnect alice"]
    assert server.sent(PROFILES_DELETE) == [{"users": ["alice"]}]
    assert server.sent(DELETE) == [{"users": ["alice"]}]
    text = seen[0]
    assert "Action: Delete user (1 item)" in text
    assert "    user: exists -> deleted" in text
    assert "    also: deletes 2 connection profile(s)" in text
    assert "    also: disconnects 1 active session(s)" in text
    assert "    also: cannot be undone" in text
    item = only(result)
    assert item["outcome"] == "done"
    assert item["deleted_profiles"] == 2 and item["disconnected"] == 1
    assert item["before"]["profiles"] == ["11", "12"]
    assert item["after"] == {"exists": False, "profiles": [], "sessions": []}
    assert "alice" not in server.users and server.sessions == []
    assert result["notes"] == [NOTE_LIVE]


async def test_a_user_without_profiles_is_deleted_without_the_profile_request(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    result = await server.call("delete_user", {"usernames": ["bob"]})
    assert server.events == ["delete bob"]
    item = only(result)
    assert item["outcome"] == "done"
    assert item["deleted_profiles"] == 0 and item["disconnected"] == 0


async def test_a_delete_that_stops_after_the_profiles_is_partial(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.fail[DELETE] = httpx.Response(500, json={"reason": "database is busy"})
    result = await server.call("delete_user", {"usernames": ["alice", "bob"]})
    alice, bob = result["items"]
    assert alice["outcome"] == "partial"
    assert alice["detail"].endswith("(done: connection profiles deleted)")
    assert alice["after"]["profiles"] == [] and "alice" in server.users
    assert bob["outcome"] == "not attempted" and "bob" in server.users


async def test_a_delete_whose_first_request_fails_is_failed_not_partial(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.fail[DELETE] = httpx.Response(500, json={"reason": "database is busy"})
    result = await server.call("delete_user", {"usernames": ["bob"]})
    assert only(result)["outcome"] == "failed" and "bob" in server.users


async def test_a_session_that_survives_the_delete_is_reported(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.connect("bob")
    server.deaf.add("bob")
    result = await server.call("delete_user", {"usernames": ["bob"]})
    item = only(result)
    assert item["outcome"] == "partial" and "bob" not in server.users
    assert MSG_STILL_CONNECTED in item["detail"]
    assert "user deleted" in item["detail"]


async def test_a_failed_disconnect_after_the_delete_names_the_tool_to_call(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("bob")
    server.fail[DISCONNECT] = httpx.Response(500, json={"reason": "busy"})
    result = await server.call("delete_user", {"usernames": ["bob"]})
    item = only(result)
    assert item["outcome"] == "partial"
    hint = f"Call disconnect_vpn_sessions for this user. {NOTE_NO_SESSION}"
    assert hint in item["detail"]
    assert item["detail"].endswith("(done: user deleted)")


async def test_the_own_account_cannot_be_deleted(tmp_path: Path) -> None:
    for mode in ("prompt", "auto"):
        server = FakeServer(tmp_path / mode, mode=mode)
        with pytest.raises(ToolError) as error:
            await server.call("delete_user", {"usernames": ["bob", "openvpn"]})
        assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
        assert server.written() == []


async def test_a_delete_is_allowed_in_auto_mode_and_declined_deletes_nothing(
    tmp_path: Path,
) -> None:
    auto = FakeServer(tmp_path / "auto", mode="auto")
    result = await auto.call("delete_user", {"usernames": ["carol"]}, answer="none")
    assert only(result)["outcome"] == "done" and "carol" not in auto.users
    prompt = FakeServer(tmp_path / "prompt")
    with pytest.raises(ToolError) as error:
        await prompt.call("delete_user", {"usernames": ["alice"]}, answer="no")
    assert str(error.value) == MSG_CANCELLED
    assert prompt.written() == [] and prompt.profiles == {"alice": ["11", "12"]}


async def test_a_profile_issued_during_the_prompt_stops_the_delete(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await approve_after(
            server,
            lambda: server.profiles["alice"].append("13"),
            "delete_user",
            {"usernames": ["alice"]},
        )
    assert str(error.value) == MSG_CHANGED and "alice" in server.users


async def test_a_missing_user_refuses_the_whole_delete(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match="There is no user named Alice"):
        await server.call("delete_user", {"usernames": ["bob", "Alice"]})
    assert server.written() == []


# --- groups -----------------------------------------------------------------------


@pytest.mark.parametrize("mode", MODES)
async def test_a_group_is_created_with_the_given_fields_and_a_restart_warning(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "create_group",
        {"name": "ops", "totp": True, "reroute_gw": "dns_only", "deny": None},
        mode=mode,
        seen=seen,
    )
    assert server.sent(GROUP_CREATE) == [
        {"name": "ops", "totp": True, "reroute_gw": "dns_only"}
    ]
    text = seen[0]
    assert "Action: Create group (1 item)" in text
    assert "    totp: (not set) -> true" in text
    assert "    reroute_gw: (not set) -> dns_only" in text
    assert "cannot connect to the VPN until Access Server is restarted" in text
    item = only(result)
    assert item["outcome"] == "done" and item["before"] == {"exists": False}
    assert item["after"]["totp"] is True and item["after"]["own"] == [
        "totp",
        "reroute_gw",
    ]
    assert result["notes"] == [NOTE_NEW_GROUP]
    assert "restarted" in NOTE_NEW_GROUP


async def test_an_empty_group_is_created_and_says_everything_is_inherited(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    await server.call("create_group", {"name": "ops"}, seen=seen)
    assert server.sent(GROUP_CREATE) == [{"name": "ops"}]
    assert "also: every value is inherited from the server" in seen[0]


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("staff", "staff is the name of an existing group"),
        ("alice", "alice is the name of an existing user"),
        ("ops ", "starts or ends with a space"),
    ],
)
async def test_a_group_name_that_is_taken_or_bad_is_refused(
    tmp_path: Path, name: str, message: str
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match=message):
        await server.call("create_group", {"name": name})
    assert server.written() == []


@pytest.mark.parametrize(
    ("tool", "args", "reason"),
    [
        (
            "create_group",
            {"name": "ops", "admin": True},
            "would become an administrator",
        ),
        (
            "create_group",
            {"name": "ops", "autologin": True},
            "autologin would be switched",
        ),
        (
            "update_group",
            {"name": "staff", "admin": True},
            "would become an administrator",
        ),
        ("update_group", {"name": "mfa", "totp": False}, "MFA would be switched off"),
        (
            "update_group",
            {"name": "mfa", "reset_to_inherited": ["totp"]},
            "MFA would be switched off",
        ),
        (
            "update_group",
            {"name": "staff", "auth_method": "saml"},
            "authentication method",
        ),
    ],
)
async def test_what_auto_mode_never_does_to_a_group(
    tmp_path: Path, tool: str, args: dict, reason: str
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError, match=reason):
        await server.call(tool, args)
    assert server.written() == []
    # The same change goes through when a person approves it.
    prompt = FakeServer(tmp_path / "prompt")
    assert only(await prompt.call(tool, args))["outcome"] == "done"


async def test_a_group_change_reaches_the_group_and_is_previewed(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "update_group",
        {
            "name": "staff",
            "totp": True,
            "reset_to_inherited": ["allow_password_change"],
        },
        seen=seen,
    )
    assert server.sent(SET) == [
        [{"name": "staff", "totp": True, "allow_password_change": None}]
    ]
    text = seen[0]
    assert "Action: Update group (1 item)" in text
    assert "    totp: false -> true" in text
    assert "allow_password_change: false -> inherited (server-wide value: true)" in text
    assert (
        "also: the group has 1 member(s); the change applies to each one that does "
        "not set the value itself" in text
    )
    item = only(result)
    assert item["outcome"] == "done" and item["after"]["own"] == ["totp"]
    assert server.value("alice", "totp") is True  # the member follows
    assert result["notes"] == [NOTE_USERPROP_CACHE]


async def test_blocking_the_own_group_is_refused_when_the_own_account_inherits_it(
    tmp_path: Path,
) -> None:
    for mode in ("prompt", "auto"):
        server = FakeServer(tmp_path / mode, mode=mode)
        server.users["openvpn"]["group"] = "staff"
        calls = (
            ("block_group", {"names": ["staff"]}),
            ("update_group", {"name": "staff", "deny_web": True}),
            ("update_group", {"name": "staff", "admin": False}),
        )
        for tool, args in calls:
            before = len(server.audit())
            if args.get("admin") is False:
                # The own account sets admin itself: the group value does not reach it.
                result = await server.call(tool, args)
                assert only(result)["outcome"] == "done"
                continue
            with pytest.raises(ToolError) as error:
                await server.call(tool, args)
            if tool == "block_group":
                assert str(error.value) == MSG_BLOCK_OWN_GROUP.format(
                    name="openvpn", group="staff"
                )
                assert server.audit()[before]["outcome"] == "failed"
                continue
            assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
            assert server.audit()[before]["outcome"] == "refused_lockout"
        assert server.sent(SET) == [[{"name": "staff", "admin": False}]]


async def test_block_group_sets_deny_then_disconnects_only_blocked_members(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["bob"]["group"] = "staff"  # sets deny=false himself
    server.users["dave"] = {"own": {}, "group": "staff"}  # inherits, not connected
    server.connect("alice")
    server.connect("bob", 1)
    server.connect("carol", 2)  # not a member
    seen: list[str] = []
    result = await server.call("block_group", {"names": ["staff"]}, seen=seen)
    item = only(result)
    assert item["outcome"] == "done", item
    assert item["disconnected"] == ["alice"]
    assert server.written() == [SET, DISCONNECT]
    assert server.sent(SET) == [[{"name": "staff", "deny": True}]]
    assert [s["username"] for s in server.sessions] == ["bob", "carol"]
    assert server.value("alice", "deny") is True
    assert server.value("bob", "deny") is False
    lines = seen[0].splitlines()
    assert lines[1] == "Action: Block group (1 item): staff"
    assert "    deny: false -> true" in lines
    assert "    also: the group has 3 member(s)" in lines
    assert "    also: disconnects the VPN sessions of 1 member(s): alice" in lines
    assert (
        "    also: not blocked, because they set deny=false themselves: bob"
    ) in lines
    assert item["before"]["members"] == ["alice", "bob", "dave"]
    assert item["after"]["deny"] is True
    assert result["notes"] == [NOTE_LIVE]
    assert [line["outcome"] for line in server.audit()] == ["applied"]


@pytest.mark.parametrize("mode", MODES)
async def test_a_member_that_drops_its_own_deny_during_the_prompt_is_a_changed_state(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)
    server.users["bob"]["group"] = "staff"  # sets deny=false himself
    server.connect("bob", 1)

    def bob_follows_the_group() -> None:
        del server.users["bob"]["own"]["deny"]

    with pytest.raises(ToolError) as error:
        await approve_after(
            server,
            bob_follows_the_group,
            "block_group",
            {"names": ["staff"]},
            mode=mode,
        )
    assert str(error.value) == MSG_CHANGED and server.sent(SET) == []
    assert [s["username"] for s in server.sessions] == ["bob"]


async def test_a_group_change_that_cannot_block_reads_no_sessions(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    result = await server.call("update_group", {"name": "staff", "deny": False})
    assert "warnings" not in only(result)
    assert server.router.sent("GET", f"{P}/vpn/status") == []


async def test_a_reset_of_a_group_block_to_a_blocking_server_value_names_the_members(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.groups["staff"]["own"]["deny"] = False
    server.server["deny"] = (True, "configuration")
    server.users["openvpn"]["own"]["deny"] = False
    server.connect("alice")
    seen: list[str] = []
    result = await server.call(
        "update_group", {"name": "staff", "reset_to_inherited": ["deny"]}, seen=seen
    )
    assert "deny: false -> inherited (server-wide value: true)" in seen[0]
    assert only(result)["warnings"] == [MSG_NOT_DISCONNECTED.format(name="alice")]


async def test_a_user_name_as_a_group_target_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for tool, args in (
        ("update_group", {"name": "alice", "totp": True}),
        ("delete_group", {"name": "alice"}),
    ):
        with pytest.raises(ToolError) as error:
            await server.call(tool, args)
        assert str(error.value) == "alice is a user, not a group."
    with pytest.raises(ToolError, match="There is no group named Staff"):
        await server.call("delete_group", {"name": "Staff"})
    assert server.written() == [] and "alice" in server.users


@pytest.mark.parametrize("mode", MODES)
async def test_a_group_delete_lists_the_members_that_lose_it(
    tmp_path: Path, mode: str
) -> None:
    server = FakeServer(tmp_path)
    server.users["bob"]["group"] = "staff"
    seen: list[str] = []
    result = await server.call("delete_group", {"name": "staff"}, mode=mode, seen=seen)
    text = seen[0]
    assert "Action: Delete group (1 item)" in text
    assert "    group: exists -> deleted" in text
    assert "    also: members that lose this group: alice, bob" in text
    assert "keep their running VPN sessions" in text
    assert "    also: the group's access list is deleted" in text
    assert "    also: cannot be undone" in text
    assert server.sent(GROUP_DELETE) == [{"groups": ["staff"]}]
    item = only(result)
    assert item["outcome"] == "done" and item["after"] == {"exists": False}
    assert item["before"]["members"] == ["alice", "bob"]
    assert item["members_without_group"] == ["alice", "bob"]
    assert server.users["alice"]["group"] is None and "staff" not in server.groups
    assert result["notes"] == [NOTE_LIVE]


async def test_a_long_member_list_is_cut_in_the_preview(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for number in range(25):
        server.users[f"m{number:02d}"] = {"own": {}, "group": "mfa"}
    server.users["evil\nname"] = {"own": {}, "group": "mfa"}
    seen: list[str] = []
    result = await server.call("delete_group", {"name": "mfa"}, seen=seen)
    wanted = "members that lose this group"
    (line,) = [text for text in seen[0].splitlines()[3:] if wanted in text]
    assert line.endswith("m18 and 6 more")
    assert "evil name, m00, m01" in line
    assert len(only(result)["members_without_group"]) == 26


async def test_long_member_names_never_push_the_count_out_of_the_preview(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    for number in range(12):
        server.users[f"{number:02d}-" + "n" * 90] = {"own": {}, "group": "mfa"}
    seen: list[str] = []
    await server.call("delete_group", {"name": "mfa"}, seen=seen)
    wanted = "members that lose this group"
    (line,) = [text for text in seen[0].splitlines()[3:] if wanted in text]
    assert line.endswith(" and 9 more") and len(line) < 300
    assert line.count("nnnn" + chr(0x2026)) == 3  # each name cut to 60 characters


async def test_a_group_without_members_says_so(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    await server.call("delete_group", {"name": "admins"}, seen=seen)
    assert "also: the group has no members" in seen[0]


async def test_the_own_group_cannot_be_deleted(tmp_path: Path) -> None:
    for mode in ("prompt", "auto"):
        server = FakeServer(tmp_path / mode, mode=mode)
        server.users["openvpn"]["group"] = "staff"
        with pytest.raises(ToolError) as error:
            await server.call("delete_group", {"name": "staff"})
        assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
        assert server.written() == [] and "staff" in server.groups


@pytest.mark.parametrize(
    ("group", "own", "reason"),
    [
        ("mfa", {}, "MFA would be switched off for user alice"),
        ("blocked", {}, "user alice would no longer be blocked"),
        (
            "ldap",
            {},
            "the authentication method of user alice would change",
        ),
    ],
)
async def test_auto_refuses_a_group_delete_that_takes_protection_from_a_member(
    tmp_path: Path, group: str, own: dict[str, Any], reason: str
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    server.groups["ldap"] = {"own": {"auth_method": "ldap"}}
    server.users["alice"] = {"own": own, "group": group}
    with pytest.raises(ToolError) as error:
        await server.call("delete_group", {"name": group}, answer="none")
    assert str(error.value) == MSG_AUTO_LIMIT.format(
        reason=f"{reason} when group {group} is deleted"
    )
    assert server.written() == [] and group in server.groups
    assert server.audit()[0]["outcome"] == "refused_auto_limit"


async def test_auto_deletes_a_group_whose_members_keep_their_protection(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    # alice sets MFA herself, bob inherits nothing that protects him, and a group
    # without members has nobody to lose anything.
    server.users["alice"] = {"own": {"totp": True}, "group": "mfa"}
    result = await server.call("delete_group", {"name": "mfa"}, answer="none")
    assert only(result)["outcome"] == "done" and "mfa" not in server.groups
    server.users["bob"]["group"] = "staff"
    result = await server.call("delete_group", {"name": "staff"}, answer="none")
    assert only(result)["outcome"] == "done"
    result = await server.call("delete_group", {"name": "blocked"}, answer="none")
    assert only(result)["outcome"] == "done"


async def test_a_person_can_approve_a_group_delete_that_lowers_mfa(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["alice"]["group"] = "mfa"
    result = await server.call("delete_group", {"name": "mfa"})
    assert only(result)["outcome"] == "done" and "mfa" not in server.groups


async def test_a_member_that_joins_during_the_prompt_stops_the_group_delete(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)

    def join() -> None:
        server.users["bob"]["group"] = "staff"

    with pytest.raises(ToolError) as error:
        await approve_after(server, join, "delete_group", {"name": "staff"})
    assert str(error.value) == MSG_CHANGED and "staff" in server.groups


async def test_the_user_and_group_tools_exist_only_in_write_mode(
    tmp_path: Path,
) -> None:
    async with Client(FakeServer(tmp_path).mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    destructive = {"delete_user", "delete_group", "block_group"}
    for name in tools_users.TOOLS:
        annotations = tools[name].annotations
        assert annotations.read_only_hint is False, name
        assert annotations.idempotent_hint is False, name
        assert annotations.destructive_hint is (name in destructive), name
        assert tools[name].meta["fastmcp"]["tags"] == ["write"]
    assert "restarted" in tools["create_group"].description
    read_only = build(Settings(url="https://as.example:943", user="u", password="p"))
    async with Client(read_only) as client:
        names = {tool.name for tool in await client.list_tools()}
    assert not names & set(tools_users.TOOLS)


# --- found by the reviews -----------------------------------------------------------


async def test_a_new_user_may_differ_from_the_own_account_only_in_letter_case(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "create_user", {"users": [{"username": "OpenVPN"}]}, seen=seen
    )
    assert only(result)["outcome"] == "done" and "OpenVPN" in server.users
    assert "a user named openvpn exists already" in seen[0]


async def test_a_new_user_preview_shows_what_the_group_gives(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.groups["staff"]["own"].update(autologin=True, deny_web=True)
    seen: list[str] = []
    await server.call(
        "create_user", {"users": [{"username": "dave", "group": "staff"}]}, seen=seen
    )
    assert "    autologin: (not set) -> true" in seen[0]
    assert "    deny_web: (not set) -> true" in seen[0]


@pytest.mark.parametrize(
    "name", ["da  ve", "dave" + chr(0x3164), "dave" + chr(0x200B), "dave" + chr(0xFE0F)]
)
async def test_a_new_name_that_would_not_be_shown_as_it_is_is_refused(
    tmp_path: Path, name: str
) -> None:
    server = FakeServer(tmp_path)
    for tool, args in (
        ("create_user", {"users": [{"username": name}]}),
        ("create_group", {"name": name}),
    ):
        with pytest.raises(ToolError, match="invisible character"):
            await server.call(tool, args)
    assert server.written() == []


async def test_a_group_that_users_already_point_at_is_not_created(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["bob"]["group"] = "ops"
    server.users["openvpn"]["group"] = "ops"
    with pytest.raises(ToolError) as error:
        await server.call("create_group", {"name": "ops", "deny": True})
    assert str(error.value) == (
        "Refused: 2 user(s) already have ops as their group although no such group "
        "exists (bob, openvpn); creating it would change these users at once. "
        "Nothing was changed."
    )
    assert server.written() == []


async def test_a_password_the_server_did_not_keep_leaves_no_file_behind(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.fail[PASSWORD] = captured("password_change_ok")  # says yes, stores nothing
    result = await server.call(
        "create_user", {"users": [{"username": "dave", "generate_password": True}]}
    )
    item = only(result)
    assert item["outcome"] == "partial"
    assert "the password was not set" in item["detail"]
    assert "the password file was removed" in item["detail"]
    assert item["path"] is None and item["reminder"] is None
    assert server.files() == []


async def test_a_delete_that_times_out_after_the_profiles_says_what_is_not_known(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    server.fail[DELETE] = httpx.ReadTimeout("slow")
    result = await server.call("delete_user", {"usernames": ["alice", "bob"]})
    alice, bob = result["items"]
    assert alice["outcome"] == "partial"
    assert "It is not known whether the user was deleted" in alice["detail"]
    assert "disconnect_vpn_sessions" in alice["detail"]
    assert alice["detail"].endswith("(done: connection profiles deleted)")
    assert bob["outcome"] == "not attempted"
    assert len(server.sent(DELETE)) == 1 and server.sent(DISCONNECT) == []


async def test_an_update_whose_write_times_out_is_not_sent_again(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.fail[SET] = httpx.ReadTimeout("slow")
    result = await server.call(
        "update_user", {"usernames": ["alice", "bob"], "totp": True}
    )
    first, second = result["items"]
    assert first["outcome"] == "unknown_after_timeout"
    assert "not repeated" in first["detail"]
    assert second["outcome"] == "not attempted"
    assert len(server.sent(SET)) == 1
    assert [line["outcome"] for line in server.audit()] == ["unknown_after_timeout"]


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("update_user", {"usernames": ["alice", "ALICE"], "totp": True}),
        ("delete_user", {"usernames": ["bob", "Bob"]}),
        ("create_user", {"users": [{"username": "dave"}, {"username": "DAVE"}]}),
    ],
)
async def test_one_name_in_two_letter_cases_is_a_duplicate(
    tmp_path: Path, tool: str, args: dict
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError, match="is in the list twice"):
        await server.call(tool, args)
    assert server.written() == []


async def test_the_own_group_is_recognised_in_any_letter_case(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.users["openvpn"]["group"] = "Staff"
    with pytest.raises(ToolError) as error:
        await server.call("block_group", {"names": ["staff"]})
    assert str(error.value) == MSG_BLOCK_OWN_GROUP.format(name="openvpn", group="staff")
    assert server.written() == []


async def test_every_write_tool_tells_the_agent_how_to_read_the_result(
    tmp_path: Path,
) -> None:
    async with Client(FakeServer(tmp_path).mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    flow = [
        name
        for name, tool in tools.items()
        if tool.annotations.read_only_hint is False and name != "login"
    ]
    assert len(flow) == 20
    for name in flow:
        description = tools[name].description
        assert "unknown_after_timeout" in description, name
        assert "never repeat an item" in description, name
        assert "relay 'notes'" in description, name
    for name in ("create_connection_profile", "create_profile_download_link"):
        assert "Do not open, copy, send or delete the saved file" in (
            tools[name].description
        )
    assert "Do not open, copy, send or delete" in tools["create_user"].description
    assert "never delete and create a user again" in tools["create_user"].description
    assert "reset_to_inherited" in tools["update_user"].description
    assert "deny is not the lockout" in tools["update_user"].description


async def test_a_created_group_is_noted_as_waiting_for_a_restart(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    await server.call("create_group", {"name": "Ops"})
    assert server.fresh("ops") and not server.fresh("staff")
    # A new session reads the same file.
    assert FakeServer(tmp_path).fresh("ops")
    # Any restart, also one made in the Admin UI, shows as another restart time.
    server.restarted = "2026-09-10T08:00:00.000000Z"
    assert not server.fresh("ops")


async def test_a_declined_or_failed_create_notes_nothing(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError):
        await server.call("create_group", {"name": "ops"}, answer="decline")
    assert not server.fresh("ops")
    assert not (tmp_path / "fresh_groups.json").exists()


async def test_a_deleted_group_is_no_longer_noted(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    await server.call("create_group", {"name": "ops"})
    await server.call("delete_group", {"name": "ops"})
    assert not server.fresh("ops")


async def test_a_group_is_created_also_when_the_restart_time_cannot_be_read(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    server = FakeServer(tmp_path)
    server.restarted = None
    result = await server.call("create_group", {"name": "ops"})
    assert only(result)["outcome"] == "done" and "ops" in server.groups
    assert "not noted as waiting for a restart" in caplog.text


async def test_a_move_of_a_connected_user_says_the_session_keeps_the_old_access(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice", "bob"], "group": "mfa"}, seen=seen
    )
    line = WARN_RECONNECT.format(name="alice")
    assert "disconnect_vpn_sessions" in line and "restart" not in line
    assert seen[0].splitlines()[2:4] == [
        "1 of 2 items need attention",
        f"Warning: alice: {line}",
    ]
    assert "also:" not in seen[0]
    alice, bob = result["items"]
    assert alice["warnings"] == [line] and "warnings" not in bob
    # The same group again is not a move.
    seen.clear()
    await server.call(
        "update_user", {"usernames": ["alice"], "group": "mfa", "totp": True}, seen=seen
    )
    assert "also:" not in seen[0]
    # Auto mode does it too: nobody is locked out.
    auto = FakeServer(tmp_path / "auto", mode="auto")
    auto.connect("alice")
    done = await auto.call("update_user", {"usernames": ["alice"], "group": "mfa"})
    assert only(done)["outcome"] == "done" and only(done)["warnings"] == [line]


async def test_a_move_into_a_group_that_waits_for_a_restart_warns_and_names_both(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    await server.call("create_group", {"name": "ops"})
    server.connect("alice")
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice"], "group": "ops"}, seen=seen
    )
    line = WARN_FRESH_GROUP.format(group="ops", name="alice")
    assert line == (
        "group ops was created after the last restart: alice cannot connect until "
        "a warm restart (warm_restart)"
    )
    # The session line would advise the very thing that locks alice out.
    assert seen[0].count("also:") == 1 and f"    also: {line}" in seen[0]
    assert only(result)["outcome"] == "done" and only(result)["warnings"] == [line]
    # After a restart, made here or anywhere else, the group is an ordinary one.
    server.restarted = "2026-09-10T08:00:00.000000Z"
    server.sessions.clear()
    seen.clear()
    await server.call("update_user", {"usernames": ["bob"], "group": "ops"}, seen=seen)
    assert "also:" not in seen[0]


async def test_a_move_into_a_group_that_waits_for_a_restart_is_refused_in_auto_mode(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    await server.call("create_group", {"name": "ops"})
    message = MSG_AUTO_FRESH_GROUP.format(group="ops", name="alice")
    assert message == (
        "Refused in automatic approval mode: group ops was created after the last "
        "restart, and alice could not connect. Run warm_restart first, then repeat."
    )
    with pytest.raises(ToolError) as refused:
        await server.call(
            "update_user", {"usernames": ["bob", "alice"], "group": "ops"}
        )
    assert str(refused.value) == MSG_AUTO_FRESH_GROUP.format(group="ops", name="bob")
    assert server.users["alice"]["group"] == "staff"
    assert server.users["bob"]["group"] is None
    with pytest.raises(ToolError) as refused:
        await server.call(
            "create_user", {"users": [{"username": "dan", "group": "ops"}]}
        )
    assert str(refused.value) == MSG_AUTO_FRESH_GROUP.format(group="ops", name="dan")
    assert "dan" not in server.users
    lines = [json.loads(x) for x in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [x["outcome"] for x in lines[-3:]] == ["refused_auto_limit"] * 3
    # After the restart the same calls go through.
    server.restarted = "2026-09-10T08:00:00.000000Z"
    done = await server.call("update_user", {"usernames": ["alice"], "group": "ops"})
    assert only(done)["outcome"] == "done"
    made = await server.call(
        "create_user", {"users": [{"username": "dan", "group": "ops"}]}
    )
    assert only(made)["outcome"] == "done"


async def test_a_user_created_in_a_group_is_warned_only_when_the_group_is_new(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    await server.call(
        "create_user", {"users": [{"username": "dan", "group": "staff"}]}, seen=seen
    )
    assert "restart" not in seen[0]
    await server.call("create_group", {"name": "ops"})
    seen.clear()
    result = await server.call(
        "create_user", {"users": [{"username": "eve", "group": "ops"}]}, seen=seen
    )
    line = WARN_FRESH_GROUP.format(group="ops", name="eve")
    assert f"    also: {line}" in seen[0] and only(result)["outcome"] == "done"


async def test_a_restart_time_that_cannot_be_read_does_not_stop_a_move(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    await server.call("create_group", {"name": "ops"})
    server.restarted = None
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice"], "group": "ops"}, seen=seen
    )
    assert only(result)["outcome"] == "done" and "also:" not in seen[0]


async def test_a_group_deleted_and_created_again_does_not_wait_for_a_restart(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    server.users["alice"]["group"] = None
    await server.call("delete_group", {"name": "staff"})
    seen: list[str] = []
    prompt = FakeServer(tmp_path)
    prompt.users, prompt.groups = server.users, server.groups
    result = await prompt.call("create_group", {"name": "Staff"}, seen=seen)
    assert f"    also: {EFFECT_KNOWN_GROUP}" in seen[0]
    assert "cannot connect" not in seen[0]
    assert "access rules of the deleted group until a warm restart" in seen[0]
    assert result["notes"] == [NOTE_KNOWN_GROUP]
    assert "warm_restart" in NOTE_KNOWN_GROUP
    assert not server.fresh("staff")
    # So a move into it is an ordinary move, in automatic mode as well.
    moved = await server.call("update_user", {"usernames": ["bob"], "group": "Staff"})
    assert only(moved)["outcome"] == "done" and "warnings" not in only(moved)
    # A group made here and deleted before any restart was never known.
    await server.call("create_group", {"name": "ops"})
    await server.call("delete_group", {"name": "ops"})
    seen.clear()
    again = await prompt.call("create_group", {"name": "ops"}, seen=seen)
    assert "cannot connect to the VPN until Access Server is restarted" in seen[0]
    assert again["notes"] == [NOTE_NEW_GROUP] and server.fresh("ops")
    # After a restart without the group, the old name is new again.
    await server.call("delete_group", {"name": "Staff"})
    server.restarted = prompt.restarted = "2026-09-10T08:00:00.000000Z"
    seen.clear()
    await prompt.call("create_group", {"name": "staff"}, seen=seen)
    assert "cannot connect to the VPN until Access Server is restarted" in seen[0]
    assert server.fresh("staff")


async def test_a_delete_is_done_also_when_the_restart_time_cannot_be_read(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    server = FakeServer(tmp_path)
    server.users["alice"]["group"] = None
    server.restarted = None
    result = await server.call("delete_group", {"name": "staff"})
    assert only(result)["outcome"] == "done" and "staff" not in server.groups
    assert "is not noted" in caplog.text


# --- block_group ------------------------------------------------------------------


@pytest.mark.parametrize("own_deny", [None, False])
async def test_blocking_the_group_of_the_own_account_is_refused(
    tmp_path: Path, own_deny: bool | None
) -> None:
    """Access Server 3.1.0 and 3.2.4 answer 400 "Cannot block group ... because the
    current user belongs to this group", also when that account sets deny=false
    itself (measured 1 Dec 2026)."""
    server = FakeServer(tmp_path)
    server.users["openvpn"]["group"] = "staff"
    if own_deny is not None:
        server.users["openvpn"]["own"]["deny"] = own_deny
    server.connect("alice")
    seen: list[str] = []
    with pytest.raises(ToolError) as error:
        await server.call("block_group", {"names": ["staff"]}, seen=seen)
    assert str(error.value) == MSG_BLOCK_OWN_GROUP.format(name="openvpn", group="staff")
    assert seen == [] and server.written() == []
    assert server.audit()[-1]["outcome"] == "failed"


async def test_update_group_deny_true_points_to_block_group(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call("update_group", {"name": "staff", "deny": True})
    assert str(error.value) == MSG_USE_BLOCK_GROUP
    assert server.written() == []
    result = await server.call("update_group", {"name": "staff", "deny": False})
    assert only(result)["outcome"] == "done"


async def test_block_group_is_allowed_in_automatic_mode(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    server.connect("alice")
    result = await server.call("block_group", {"names": ["staff"]}, answer="none")
    assert only(result)["outcome"] == "done"
    assert result["approval"] == "auto"
    assert server.sessions == []


async def test_a_member_that_stays_connected_is_a_partial_result(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    server.deaf.add("alice")
    result = await server.call("block_group", {"names": ["staff"]})
    item = only(result)
    assert item["outcome"] == "partial"
    assert item["detail"] == (
        f"{MSG_STILL_CONNECTED} for: alice (done: deny set, disconnected alice)"
    )


async def test_a_failed_disconnect_is_a_partial_result_that_names_who_is_left(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["dave"] = {"own": {}, "group": "staff"}
    server.connect("alice")
    server.connect("dave", 1)
    server.fail[DISCONNECT] = [None, httpx.Response(500, json={"reason": "busy"})]
    result = await server.call("block_group", {"names": ["staff"]})
    item = only(result)
    assert item["outcome"] == "partial"
    hint = f"Call disconnect_vpn_sessions for: dave. {NOTE_NO_SESSION}"
    assert hint in item["detail"]
    assert item["detail"].endswith("(done: deny set, disconnected alice)")
    assert server.value("staff", "deny") is True


async def test_a_group_blocked_already_still_disconnects_its_members(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["alice"]["group"] = "blocked"
    server.connect("alice")
    seen: list[str] = []
    result = await server.call("block_group", {"names": ["blocked"]}, seen=seen)
    assert only(result)["disconnected"] == ["alice"]
    lines = seen[0].splitlines()
    assert "    deny: true -> true" in lines
    assert "    also: the group is blocked already" in lines
    assert server.sessions == []


async def test_a_group_with_no_connected_member_disconnects_nobody(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call("block_group", {"names": ["staff"]}, seen=seen)
    assert only(result)["disconnected"] == []
    assert "    also: no blocked member is connected now" in seen[0].splitlines()
    assert server.written() == [SET]


async def test_two_groups_in_one_call_each_disconnect_their_own_members(
    tmp_path: Path,
) -> None:
    """QA TC624: the second group's members were cut under the first item, and the
    first group's member stayed connected."""
    server = FakeServer(tmp_path)
    server.groups["contractors"] = {"own": {}}
    server.users["dave"] = {"own": {}, "group": "contractors"}
    server.connect("alice")
    server.connect("dave", 1)
    server.connect("carol", 2)  # in no group
    seen: list[str] = []
    result = await server.call(
        "block_group", {"names": ["staff", "contractors"]}, seen=seen
    )
    staff, contractors = result["items"]
    assert (staff["target"], staff["outcome"]) == ("staff", "done")
    assert staff["disconnected"] == ["alice"]
    assert (contractors["target"], contractors["outcome"]) == ("contractors", "done")
    assert contractors["disconnected"] == ["dave"]
    assert [s["username"] for s in server.sessions] == ["carol"]
    assert "    also: disconnects the VPN sessions of 1 member(s): alice" in seen[0]
    assert "    also: disconnects the VPN sessions of 1 member(s): dave" in seen[0]


async def test_a_user_name_is_refused_as_a_group(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call("block_group", {"names": ["alice"]})
    assert str(error.value) == "alice is a user, not a group."
    assert server.written() == []


# --- update_user(remove_from_group=true) ------------------------------------------


async def test_remove_from_group_sends_group_null(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice"], "remove_from_group": True}, seen=seen
    )
    item = only(result)
    assert item["outcome"] == "done", item
    assert server.sent(SET) == [[{"name": "alice", "group": None}]]
    assert item["before"]["group"] == "staff"
    assert item["after"]["group"] is None
    assert server.users["alice"]["group"] is None
    assert "    group: staff -> (no group)" in seen[0].splitlines()
    # staff set totp and allow_password_change; the server values apply now.
    assert "    allow_password_change: false -> true" in seen[0].splitlines()
    assert result["notes"] == [f"{NOTE_USERPROP_CACHE} {NOTE_GROUP_LEFT}"]


async def test_remove_from_group_goes_with_other_fields(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    await server.call(
        "update_user",
        {"usernames": ["alice"], "remove_from_group": True, "deny_web": True},
    )
    assert server.sent(SET) == [[{"name": "alice", "deny_web": True, "group": None}]]


async def test_remove_from_group_and_group_together_are_refused(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_user",
            {"usernames": ["alice"], "remove_from_group": True, "group": "admins"},
        )
    assert str(error.value) == MSG_GROUP_AND_REMOVE
    assert server.written() == []


async def test_remove_from_group_false_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_user", {"usernames": ["alice"], "remove_from_group": False}
        )
    assert str(error.value) == "Refused: remove_from_group takes only true."
    assert server.written() == []


async def test_taking_the_own_account_out_of_its_group_is_refused(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["openvpn"]["group"] = "staff"
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_user", {"usernames": ["openvpn"], "remove_from_group": True}
        )
    assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
    assert server.written() == []


async def test_leaving_a_group_that_gave_mfa_is_refused_in_automatic_mode(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path, mode="auto")
    server.users["dave"] = {"own": {}, "group": "mfa"}
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_user",
            {"usernames": ["dave"], "remove_from_group": True},
            answer="none",
        )
    assert str(error.value) == MSG_AUTO_LIMIT.format(
        reason="MFA would be switched off for user dave"
    )
    assert server.written() == []


async def test_a_connected_user_is_warned_to_reconnect(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.connect("alice")
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": ["alice"], "remove_from_group": True}, seen=seen
    )
    line = WARN_RECONNECT.format(name="alice")
    assert only(result)["warnings"] == [line]
    assert f"    also: {line}" in seen[0].splitlines()


# Measured on 3.2.4 and 3.1.0 (1 Dec 2026): a user with its own access list keeps the
# address pool it has until a warm restart, whatever the group change; an access list of
# the group alone does not do that.
@pytest.mark.parametrize(
    ("user", "change"),
    [
        ("alice", {"remove_from_group": True}),
        ("alice", {"group": "admins"}),
        ("bob", {"group": "staff"}),
    ],
)
async def test_a_group_change_of_a_user_with_its_own_access_list_needs_a_restart(
    tmp_path: Path, user: str, change: dict[str, Any]
) -> None:
    server = FakeServer(tmp_path)
    server.access[user] = ["1.1.1.1/32"]
    seen: list[str] = []
    result = await server.call(
        "update_user", {"usernames": [user], **change}, seen=seen
    )
    line = WARN_ACCESS_LIST_POOL.format(name=user)
    assert only(result)["warnings"] == [line]
    assert f"    also: {line}" in seen[0].splitlines()


async def test_an_access_list_of_the_group_alone_needs_no_restart(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.access["staff"] = ["1.1.1.1/32"]
    result = await server.call(
        "update_user", {"usernames": ["alice"], "remove_from_group": True}
    )
    assert "warnings" not in only(result)


async def test_a_connected_user_with_its_own_access_list_is_told_to_restart(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.access["alice"] = ["1.1.1.1/32"]
    server.connect("alice")
    result = await server.call(
        "update_user", {"usernames": ["alice"], "remove_from_group": True}
    )
    assert only(result)["warnings"] == [WARN_ACCESS_LIST_POOL.format(name="alice")]


async def test_a_change_without_a_group_change_does_not_read_the_access_list(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.access["alice"] = ["1.1.1.1/32"]
    result = await server.call(
        "update_user", {"usernames": ["alice"], "allow_password_change": True}
    )
    assert "warnings" not in only(result)
    assert server.access_reads == 0


async def test_leaving_a_blocking_group_unblocks_and_a_blocking_server_value_warns(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["dave"] = {"own": {}, "group": "blocked"}
    seen: list[str] = []
    await server.call(
        "update_user", {"usernames": ["dave"], "remove_from_group": True}, seen=seen
    )
    assert "    deny: true -> false" in seen[0].splitlines()


async def test_a_user_in_no_group_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call(
            "update_user", {"usernames": ["bob"], "remove_from_group": True}
        )
    assert str(error.value) == MSG_IN_NO_GROUP.format(name="bob")
    assert server.written() == []


# --- reset_user_password ----------------------------------------------------------


async def test_a_new_password_goes_to_a_file_and_never_into_the_result(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    seen: list[str] = []
    result = await server.call(
        "reset_user_password", {"usernames": ["alice"]}, seen=seen
    )
    item = only(result)
    assert item["outcome"] == "done", item
    password = server.passwords["alice"]
    path = Path(item["path"])
    assert path.read_text("utf-8") == password + "\n"
    if sys.platform != "win32":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert item["reminder"] == DELIVERY_REMINDER
    assert item["before"]["password_defined"] is False
    assert item["after"]["password_defined"] is True
    assert password not in json.dumps(result)
    assert password not in seen[0]
    assert password not in (tmp_path / "audit.jsonl").read_text("utf-8")
    lines = seen[0].splitlines()
    assert lines[1] == "Action: Reset password (1 item): alice"
    assert "    password: (not set) -> new, saved to a file" in lines
    assert f"    also: {NOTE_PASSWORD_RESET}" in lines
    assert result["notes"] == [NOTE_PASSWORD_RESET]
    assert [line["outcome"] for line in server.audit()] == ["applied"]


async def test_two_users_get_two_files(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.passwords["bob"] = "Old-pass-1"
    result = await server.call("reset_user_password", {"usernames": ["alice", "bob"]})
    paths = [Path(item["path"]) for item in result["items"]]
    assert len(set(paths)) == 2
    assert server.passwords["bob"] != "Old-pass-1"
    assert result["items"][1]["before"]["password_defined"] is True


async def test_a_user_with_ldap_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.users["dave"] = {"own": {"auth_method": "ldap"}, "group": None}
    with pytest.raises(ToolError) as error:
        await server.call("reset_user_password", {"usernames": ["dave"]})
    assert str(error.value) == MSG_PASSWORD_NEEDS_LOCAL.format(
        name="dave", method="ldap"
    )
    assert server.written() == []


async def test_the_own_account_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call("reset_user_password", {"usernames": ["openvpn"]})
    assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
    assert server.written() == []
    assert server.audit()[-1]["outcome"] == "refused_lockout"


async def test_automatic_mode_refuses_a_password_reset(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    with pytest.raises(ToolError) as error:
        await server.call(
            "reset_user_password", {"usernames": ["alice"]}, answer="none"
        )
    assert str(error.value) == MSG_AUTO_LIMIT.format(reason=AUTO_PASSWORD)
    assert server.written() == []


async def test_a_failed_change_removes_the_file(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.fail[PASSWORD] = httpx.Response(403, json={"reason": "policy"})
    result = await server.call("reset_user_password", {"usernames": ["alice"]})
    item = only(result)
    assert item["outcome"] == "failed"
    assert "password was not set" in item["detail"]
    assert "path" not in item
    out = server.settings.resolved_output_dir()
    assert not out.exists() or list(out.iterdir()) == []
    assert result["notes"] == []


async def test_a_timeout_keeps_the_file_and_is_unknown(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.fail[PASSWORD] = httpx.ReadTimeout("slow")
    result = await server.call("reset_user_password", {"usernames": ["alice"]})
    item = only(result)
    assert item["outcome"] == "unknown_after_timeout"
    assert Path(item["path"]).exists()
    assert item["reminder"] == DELIVERY_REMINDER
    assert "the password in the file may or may not be set" in item["detail"]
    assert server.sent(PASSWORD) and len(server.sent(PASSWORD)) == 1


async def test_a_name_that_is_a_group_is_refused_for_a_password(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call("reset_user_password", {"usernames": ["staff"]})
    assert str(error.value) == "staff is a group, not a user."


# --- reset_user_mfa ---------------------------------------------------------------


async def test_the_new_secret_never_reaches_the_result_the_audit_or_the_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    server = FakeServer(tmp_path)
    server.users["carol"]["mfa"] = "enrolled"
    seen: list[str] = []
    result = await server.call("reset_user_mfa", {"usernames": ["carol"]}, seen=seen)
    item = only(result)
    assert item["outcome"] == "done", item
    assert item["before"]["mfa_status"] == "enrolled"
    assert item["after"]["mfa_status"] == "pending"
    assert item["after"]["totp_locked"] is False
    for text in (json.dumps(result), seen[0], caplog.text):
        assert SECRET not in text
    assert SECRET not in (tmp_path / "audit.jsonl").read_text("utf-8")
    lines = seen[0].splitlines()
    assert lines[1] == "Action: Reset MFA (1 item): carol"
    assert "    mfa_status: enrolled -> pending" in lines
    assert f"    also: {NOTE_MFA_RESET}" in lines
    assert result["notes"] == [NOTE_MFA_RESET]


async def test_the_request_asks_for_a_new_secret_and_unlocks(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.users["carol"]["mfa"] = "enrolled"
    await server.call("reset_user_mfa", {"usernames": ["carol"]})
    assert server.sent(MFA) == [
        {"username": "carol", "reset_secret": True, "locked": False}
    ]


async def test_a_user_without_mfa_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for status in ("disabled", "pending"):
        server.users["alice"]["mfa"] = status
        with pytest.raises(ToolError) as error:
            await server.call("reset_user_mfa", {"usernames": ["alice"]})
        assert str(error.value) == MSG_NO_MFA_TO_RESET.format(name="alice")
    assert server.written() == []


async def test_a_saml_user_is_refused(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    for method in ("saml", "pas_only"):
        server.users["dave"] = {
            "own": {"auth_method": method},
            "group": None,
            "mfa": "enrolled",
        }
        with pytest.raises(ToolError) as error:
            await server.call("reset_user_mfa", {"usernames": ["dave"]})
        assert str(error.value) == MSG_MFA_NOT_ALLOWED.format(
            name="dave", method=method
        )
    assert server.written() == []


async def test_the_own_account_is_refused_an_mfa_reset(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    server.users["openvpn"]["mfa"] = "enrolled"
    with pytest.raises(ToolError) as error:
        await server.call("reset_user_mfa", {"usernames": ["openvpn"]})
    assert str(error.value) == MSG_LOCKOUT.format(name="openvpn")
    assert server.written() == []
    assert server.audit()[-1]["outcome"] == "refused_lockout"


async def test_automatic_mode_refuses_an_mfa_reset(tmp_path: Path) -> None:
    server = FakeServer(tmp_path, mode="auto")
    server.users["carol"]["mfa"] = "enrolled"
    with pytest.raises(ToolError) as error:
        await server.call("reset_user_mfa", {"usernames": ["carol"]}, answer="none")
    assert str(error.value) == MSG_AUTO_LIMIT.format(reason=AUTO_MFA)
    assert server.written() == []


async def test_an_unknown_user_is_refused_before_any_request(tmp_path: Path) -> None:
    server = FakeServer(tmp_path)
    with pytest.raises(ToolError) as error:
        await server.call("reset_user_mfa", {"usernames": ["nobody"]})
    assert "There is no user named nobody" in str(error.value)
    assert server.written() == []
    assert "nobody" not in server.users


async def test_mfa_still_enrolled_after_the_reset_is_a_partial_result(
    tmp_path: Path,
) -> None:
    server = FakeServer(tmp_path)
    server.users["carol"]["mfa"] = "enrolled"
    server.fail[MFA] = httpx.Response(200, json={"totp_secret": SECRET})
    result = await server.call("reset_user_mfa", {"usernames": ["carol"]})
    item = only(result)
    assert item["outcome"] == "partial"
    assert item["detail"] == (
        "Access Server still shows MFA set up for the user (done: written)"
    )
    assert SECRET not in json.dumps(result)
