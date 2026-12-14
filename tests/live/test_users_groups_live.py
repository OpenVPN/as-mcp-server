"""User and group tools against both real servers. Every test works on throwaway
names and leaves the stand as it found it."""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult
from fastmcp.exceptions import ToolError

from as_mcp_server.client import (
    ClientHolder,
    MfaEnrollmentRequiredError,
    MfaRequiredError,
)
from as_mcp_server.texts import (
    AUTO_DELETE,
    MSG_AUTO_FRESH_GROUP,
    MSG_AUTO_LIMIT,
    MSG_CANCELLED,
    MSG_CHANGED,
    MSG_IN_NO_GROUP,
    MSG_LOCKOUT,
    MSG_NO_MFA_TO_RESET,
    MSG_NOT_DISCONNECTED,
    MSG_USE_BLOCK_GROUP,
    NOTE_MFA_RESET,
    NOTE_PASSWORD_RESET,
    WARN_ACCESS_LIST_POOL,
    WARN_FRESH_GROUP,
    WARN_OWN_MFA,
    WARN_RECONNECT,
)
from as_mcp_server.tools_users import NOTE_GROUP_LEFT, NOTE_NEW_GROUP
from as_mcp_server.writes import NOTE_USERPROP_CACHE
from tests.conftest import MODES, call_tool
from tests.live.conftest import settings_for
from tests.live.test_writes_live import Live, sacli
from tests.live.vpn_clients import VpnClient, for_the_stand, require_client_image

SERVER_VALUES = {
    "deny": False,
    "deny_web": False,
    "admin": False,
    "autologin": False,
    "auth_method": "local",
    "totp": False,
    "allow_password_change": True,
    "allow_generate_profiles": True,
    "reroute_gw": True,
}


class Scratch:
    """Throwaway names of one test, and the broom that removes them."""

    def __init__(self, live: Live) -> None:
        self.live = live
        tag = os.urandom(3).hex()
        self.user = f"mcp-live-{tag}"
        self.other = f"mcp-live-{tag}-b"
        self.group = f"mcp-live-g-{tag}"
        self.group2 = f"mcp-live-g-{tag}-b"
        self.clients: list[VpnClient] = []

    async def call(self, tool: str, args: dict | None = None, **options):
        return await self.live.call(tool, args, **options)

    async def auto(self, tool: str, args: dict | None = None):
        return await call_tool(self.live.auto, tool, args, answer="none")

    async def user_record(self, name: str) -> dict | None:
        found = (await self.call("list_users", {"usernames": [name]}))["profiles"]
        return next((user for user in found if user["name"] == name), None)

    async def group_record(self, name: str) -> dict | None:
        found = await self.call(
            "list_groups", {"group_names": [name], "include_members": True}
        )
        return next((g for g in found["profiles"] if g["name"] == name), None)

    async def sessions(self, name: str) -> list[dict]:
        status = await self.call("get_active_vpn_connections")
        return [s for s in status["vpn_clients"] if s["username"] == name]

    async def connect(self, name: str, profile: Path, auth: Path | None = None):
        client = VpnClient(
            f"live-ug-{self.live.name}-{len(self.clients)}", profile, auth
        )
        self.clients.append(client.start())
        assert client.wait_connected(), client.log()[-600:]
        for _ in range(40):
            if await self.sessions(name):
                return client
            await asyncio.sleep(0.5)
        raise AssertionError("the session never appeared in /vpn/status")

    async def autologin_profile(self, name: str) -> Path:
        made = await self.call(
            "create_connection_profile",
            {"usernames": [name], "profile_type": "autologin"},
        )
        path = Path(made["items"][0]["path"])
        return for_the_stand(path, self.live.name, self.live.tmp_path)

    async def sweep(self) -> None:
        for client in self.clients:
            client.stop()
        for name in (self.user, self.other):
            for _ in range(30):
                if not await self.sessions(name):
                    break
                with contextlib.suppress(ToolError):
                    await self.auto("disconnect_vpn_sessions", {"usernames": [name]})
                await asyncio.sleep(0.5)
            if await self.live.profiles(name):
                await self.call("delete_connection_profiles", {"username": name})
        for name in (self.user, self.other, self.group, self.group2):
            # No check: a name the test already removed is the normal case.
            subprocess.run(
                [
                    "docker",
                    "exec",
                    self.live.name,
                    "sacli",
                    "--user",
                    name,
                    "UserPropDelAll",
                ],
                capture_output=True,
            )


@pytest.fixture
async def scratch(stand, tmp_path: Path):
    if shutil.which("docker") is None:
        pytest.skip("docker is needed to clean up after the test")
    name, settings = stand
    live = Live(name, settings, tmp_path)
    users = len((await live.call("list_users", {"page_size": 1000}))["profiles"])
    groups = len((await live.call("list_groups", {}))["profiles"])
    profiles = len(await live.profiles())
    made = Scratch(live)
    try:
        yield made
    finally:
        await made.sweep()
        after = await live.call("list_users", {"page_size": 1000})
        assert len(after["profiles"]) == users
        assert len((await live.call("list_groups", {}))["profiles"]) == groups
        assert len(await live.profiles()) == profiles


def values(record: dict) -> dict:
    return {name: record[name]["value"] for name in SERVER_VALUES}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("kind", ["user", "group"])
async def test_a_server_default_changed_while_the_question_is_open_stops_a_create(
    scratch, mode: str, kind: str
) -> None:
    """Security review MCP-04: `__DEFAULT__` gets administrator rights while the
    administrator reads the question, which showed the new record without them."""
    stand = scratch.live.name
    default = ("--user", "__DEFAULT__", "--key", "prop_superuser")
    if kind == "user":
        tool, args = "create_user", {"users": [{"username": scratch.user}]}
    else:
        tool, args = "create_group", {"name": scratch.group}

    async def handler(message, response_type, params, context):
        sacli(stand, *default, "--value", "true", "UserPropPut")
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    try:
        async with Client(
            scratch.live.mcp, mode=mode, elicitation_handler=handler
        ) as client:
            with pytest.raises(ToolError) as refused:
                await client.call_tool(tool, args)
    finally:
        sacli(stand, *default, "UserPropDel")
    assert str(refused.value) == MSG_CHANGED
    assert await scratch.user_record(scratch.user) is None
    assert await scratch.group_record(scratch.group) is None
    assert scratch.live.audit()[-1]["outcome"] == "refused_changed"


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("joiner", ["a user", "the own account"])
async def test_a_member_who_joins_while_the_question_is_open_stops_a_group_change(
    scratch, mode: str, joiner: str
) -> None:
    """Security review MCP-05: someone joins the group while the administrator reads
    the question, which showed the group without that member."""
    stand = scratch.live.name
    await scratch.auto("create_group", {"name": scratch.group})
    name = scratch.live.settings.user
    if joiner == "a user":
        name = scratch.user
        await scratch.auto("create_user", {"users": [{"username": name}]})
    membership = ("--user", name, "--key", "conn_group")

    async def handler(message, response_type, params, context):
        sacli(stand, *membership, "--value", scratch.group, "UserPropPut")
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    try:
        async with Client(
            scratch.live.mcp, mode=mode, elicitation_handler=handler
        ) as client:
            with pytest.raises(ToolError) as refused:
                await client.call_tool(
                    "update_group",
                    {"name": scratch.group, "allow_generate_profiles": False},
                )
    finally:
        sacli(stand, *membership, "UserPropDel")
    assert str(refused.value) == MSG_CHANGED
    group = await scratch.group_record(scratch.group)
    assert group["allow_generate_profiles"]["value"] is True
    assert scratch.live.audit()[-1]["outcome"] == "refused_changed"


@pytest.mark.parametrize("mode", MODES)
async def test_the_own_account_changed_while_the_question_is_open_stops_a_write(
    scratch, mode: str
) -> None:
    """The lockout checks read the own account before the question, so a change of
    it while the question is open must stop the write."""
    stand = scratch.live.name
    await scratch.auto("create_group", {"name": scratch.group})
    own_value = ("--user", scratch.live.settings.user, "--key", "prop_autogenerate")

    async def handler(message, response_type, params, context):
        sacli(stand, *own_value, "--value", "true", "UserPropPut")
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    try:
        async with Client(
            scratch.live.mcp, mode=mode, elicitation_handler=handler
        ) as client:
            with pytest.raises(ToolError) as refused:
                await client.call_tool(
                    "update_group",
                    {"name": scratch.group, "allow_generate_profiles": False},
                )
        own = await scratch.user_record(scratch.live.settings.user)
        assert own["allow_generate_profiles"]["inherited"] is False
    finally:
        sacli(stand, *own_value, "UserPropDel")
    assert str(refused.value) == MSG_CHANGED
    group = await scratch.group_record(scratch.group)
    assert group["allow_generate_profiles"]["value"] is True
    assert scratch.live.audit()[-1]["outcome"] == "refused_changed"


@pytest.mark.parametrize("mode", MODES)
async def test_a_member_that_stops_setting_deny_itself_stops_a_group_block(
    scratch, mode: str
) -> None:
    """The question names the members a block does not reach; one of them starts to
    follow the group while the question is open."""
    stand = scratch.live.name
    name = scratch.user
    await scratch.auto("create_group", {"name": scratch.group})
    await scratch.call(
        "create_user", {"users": [{"username": name, "group": scratch.group}]}
    )
    await scratch.call("update_user", {"usernames": [name], "deny": False})
    assert (await scratch.user_record(name))["deny"]["inherited"] is False

    async def handler(message, response_type, params, context):
        sacli(stand, "--user", name, "--key", "prop_deny", "UserPropDel")
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    seen: list[str] = []
    with pytest.raises(ToolError):
        await scratch.call(
            "block_group", {"names": [scratch.group]}, seen=seen, answer="no"
        )
    assert f"they set deny=false themselves: {name}" in seen[0]
    async with Client(
        scratch.live.mcp, mode=mode, elicitation_handler=handler
    ) as client:
        with pytest.raises(ToolError) as refused:
            await client.call_tool("block_group", {"names": [scratch.group]})
    assert str(refused.value) == MSG_CHANGED
    assert (await scratch.user_record(name))["deny"]["inherited"] is True
    assert (await scratch.group_record(scratch.group))["deny"]["value"] is False
    assert scratch.live.audit()[-1]["outcome"] == "refused_changed"


async def test_a_user_lives_in_automatic_mode_until_the_delete_which_needs_a_person(
    scratch,
) -> None:
    name = scratch.user
    created = await scratch.auto(
        "create_user", {"users": [{"username": name, "generate_password": True}]}
    )
    (item,) = created["items"]
    assert item["outcome"] == "done" and created["approval"] == "auto"
    assert item["before"] == {"exists": False}
    assert item["after"] == {
        **SERVER_VALUES,
        "group": None,
        "own": [],
        "password_defined": True,
    }
    path = Path(item["path"])
    password = path.read_text("utf-8").strip()
    assert len(password) >= 20 and password not in str(created)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    moved = await scratch.auto("update_user", {"usernames": [name], "group": "staff"})
    assert moved["items"][0]["after"]["group"] == "staff"
    assert (await scratch.user_record(name))["group"] == "staff"

    await scratch.auto("create_connection_profile", {"usernames": [name]})
    await scratch.auto("create_profile_download_link", {"usernames": [name]})
    assert len(await scratch.live.profiles(name)) == 1

    blocked = await scratch.auto("block_user", {"usernames": [name]})
    assert blocked["items"][0]["after"]["deny"] is True
    unblocked = await scratch.auto("update_user", {"usernames": [name], "deny": False})
    assert unblocked["items"][0]["after"]["deny"] is False

    with pytest.raises(ToolError) as refused:
        await scratch.auto("delete_user", {"usernames": [name]})
    assert str(refused.value) == MSG_AUTO_LIMIT.format(reason=AUTO_DELETE)
    assert await scratch.user_record(name) is not None
    assert len(await scratch.live.profiles(name)) == 1

    deleted = await scratch.call("delete_user", {"usernames": [name]})
    (item,) = deleted["items"]
    assert item["outcome"] == "done" and item["deleted_profiles"] == 1
    assert item["after"] == {"exists": False, "profiles": [], "sessions": []}
    assert await scratch.user_record(name) is None
    assert await scratch.live.profiles(name) == []

    lines = scratch.live.audit()
    assert [line["tool"] for line in lines] == [
        "create_user",
        "update_user",
        "create_connection_profile",
        "create_profile_download_link",
        "block_user",
        "update_user",
        "delete_user",
        "delete_user",
    ]
    assert [line["outcome"] for line in lines] == [
        *["applied"] * 6,
        "refused_auto_limit",
        "applied",
    ]
    assert password not in (scratch.live.tmp_path / "audit.jsonl").read_text("utf-8")


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_every_field_of_a_user_is_set_read_back_and_reset(scratch, mode) -> None:
    name = scratch.user
    await scratch.call("create_user", {"users": [{"username": name}]}, mode=mode)
    changes = {
        "deny_web": True,
        "admin": True,
        "autologin": True,
        "auth_method": "pam",
        "totp": True,
        "allow_password_change": False,
        "allow_generate_profiles": False,
        "reroute_gw": "dns_only",
    }
    seen: list[str] = []
    result = await scratch.call(
        "update_user", {"usernames": [name], **changes}, mode=mode, seen=seen
    )
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert {k: item["after"][k] for k in changes} == changes
    assert sorted(item["after"]["own"]) == sorted(changes)
    assert "    reroute_gw: true -> dns_only" in seen[0]
    assert values(await scratch.user_record(name)) == {**SERVER_VALUES, **changes}

    seen.clear()
    result = await scratch.call(
        "update_user",
        {"usernames": [name], "reset_to_inherited": list(changes)},
        mode=mode,
        seen=seen,
    )
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    # What the preview promised is what the server shows afterwards.
    assert "totp: true -> inherited (server-wide value: false)" in seen[0]
    assert "reroute_gw: dns_only -> inherited (server-wide value: true)" in seen[0]
    assert "auth_method: pam -> inherited (server-wide value: local)" in seen[0]
    assert item["after"]["own"] == []
    assert values(await scratch.user_record(name)) == SERVER_VALUES


async def test_a_user_is_created_with_group_block_and_method(scratch) -> None:
    result = await scratch.call(
        "create_user",
        {
            "users": [
                {"username": scratch.user, "group": "staff", "deny": True},
                {"username": scratch.other, "auth_method": "radius"},
            ]
        },
    )
    first, second = result["items"]
    assert first["outcome"] == second["outcome"] == "done"
    assert first["after"]["group"] == "staff" and first["after"]["deny"] is True
    assert first["after"]["own"] == ["deny"]
    assert second["after"]["auth_method"] == "radius"
    assert second["after"]["password_defined"] is False
    assert len({line["batch_id"] for line in scratch.live.audit()}) == 1


async def test_what_the_server_would_accept_and_the_tools_refuse(scratch) -> None:
    name = scratch.user
    refused = [
        ("create_user", {"users": [{"username": name, "group": "no-such-group"}]}),
        ("create_user", {"users": [{"username": name, "group": "alice"}]}),
        ("create_user", {"users": [{"username": "alice"}]}),
        ("create_user", {"users": [{"username": "staff"}]}),
        ("create_group", {"name": "alice"}),
        ("create_group", {"name": "staff"}),
        ("delete_user", {"usernames": ["staff"]}),
        ("delete_group", {"name": "alice"}),
        ("update_user", {"usernames": ["alice"], "group": "no-such-group"}),
        ("update_user", {"usernames": ["no-such-user"], "totp": True}),
        ("update_group", {"name": "no-such-group", "totp": True}),
    ]
    for tool, args in refused:
        with pytest.raises(ToolError):
            await scratch.call(tool, args)
    with pytest.raises(ToolError, match=r"whereas `[^`]+` uses `pam`"):
        await scratch.call(
            "create_user",
            {
                "users": [
                    {"username": name, "auth_method": "pam", "generate_password": True}
                ]
            },
        )
    assert await scratch.user_record(name) is None
    assert await scratch.user_record("no-such-user") is None
    assert {line["outcome"] for line in scratch.live.audit()} == {"failed"}


async def test_the_own_account_and_automatic_mode_are_guarded_on_a_real_server(
    scratch,
) -> None:
    own = scratch.live.settings.user
    for tool, args in (
        ("delete_user", {"usernames": [own]}),
        ("update_user", {"usernames": [own], "admin": False}),
        ("update_user", {"usernames": [own], "reset_to_inherited": ["admin"]}),
        ("update_user", {"usernames": [own], "group": "staff"}),
        ("update_user", {"usernames": [own], "deny_web": True}),
    ):
        with pytest.raises(ToolError) as error:
            await scratch.call(tool, args)
        assert str(error.value) == MSG_LOCKOUT.format(name=own)
    for tool, args, reason in (
        (
            "create_user",
            {"users": [{"username": scratch.user, "admin": True}]},
            f"user {scratch.user} would become an administrator",
        ),
        (
            "create_user",
            {"users": [{"username": scratch.user, "auth_method": "pam"}]},
            f"user {scratch.user} would be created with the authentication method pam",
        ),
        (
            "update_user",
            {"usernames": ["alice"], "autologin": True},
            "autologin would be switched on for user alice",
        ),
        (
            "create_group",
            {"name": scratch.group, "admin": True},
            f"group {scratch.group} would become an administrator",
        ),
    ):
        with pytest.raises(ToolError) as error:
            await scratch.auto(tool, args)
        assert str(error.value) == MSG_AUTO_LIMIT.format(reason=reason)
    assert await scratch.user_record(scratch.user) is None
    assert await scratch.group_record(scratch.group) is None


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
async def test_a_group_lives_from_create_to_delete(scratch, mode) -> None:
    group, name = scratch.group, scratch.user
    seen: list[str] = []
    created = await scratch.call(
        "create_group",
        {"name": group, "totp": True, "allow_generate_profiles": False},
        mode=mode,
        seen=seen,
    )
    (item,) = created["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["own"] == ["totp", "allow_generate_profiles"]
    assert created["notes"] == [NOTE_NEW_GROUP]
    assert "until Access Server is restarted" in seen[0]

    await scratch.call("create_user", {"users": [{"username": name, "group": group}]})
    member = await scratch.user_record(name)
    assert member["totp"]["value"] is True
    assert member["totp"]["inherited_source_type"] == "group"

    seen.clear()
    updated = await scratch.call(
        "update_group",
        {"name": group, "reroute_gw": "disable", "reset_to_inherited": ["totp"]},
        mode=mode,
        seen=seen,
    )
    (item,) = updated["items"]
    assert item["outcome"] == "done", item
    assert "totp: true -> inherited (server-wide value: false)" in seen[0]
    assert item["after"]["totp"] is False and item["after"]["reroute_gw"] == "disable"
    member = await scratch.user_record(name)
    assert member["totp"]["value"] is False
    assert member["reroute_gw"]["value"] == "disable"

    seen.clear()
    deleted = await scratch.call("delete_group", {"name": group}, mode=mode, seen=seen)
    (item,) = deleted["items"]
    assert item["outcome"] == "done", item
    assert item["members_without_group"] == [name]
    assert f"members that lose this group: {name}" in seen[0]
    assert await scratch.group_record(group) is None
    member = await scratch.user_record(name)
    assert "group" not in member and values(member) == SERVER_VALUES


# --- real VPN clients -------------------------------------------------------------


async def test_a_generated_password_signs_in_and_a_deleted_user_is_disconnected(
    scratch,
) -> None:
    require_client_image()
    name, live = scratch.user, scratch.live
    created = await scratch.call(
        "create_user", {"users": [{"username": name, "generate_password": True}]}
    )
    password_file = Path(created["items"][0]["path"])
    made = await scratch.call("create_connection_profile", {"usernames": [name]})
    profile = for_the_stand(Path(made["items"][0]["path"]), live.name, live.tmp_path)
    auth = live.tmp_path / "auth.txt"
    auth.write_text(f"{name}\n{password_file.read_text('utf-8')}", "utf-8")
    auth.chmod(0o600)
    client = await scratch.connect(name, profile, auth)

    seen: list[str] = []
    result = await scratch.call("delete_user", {"usernames": [name]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert item["deleted_profiles"] == 1 and item["disconnected"] == 1
    assert "disconnects 1 active session(s)" in seen[0]
    assert client.wait_exited(), client.log()[-600:]
    assert await scratch.sessions(name) == []
    assert await scratch.user_record(name) is None

    again = VpnClient(f"{client.name}-again", profile, auth).start()
    scratch.clients.append(again)
    assert again.wait_exited(30) and again.refused()


async def test_a_block_through_a_move_or_a_reset_names_the_user_and_leaves_the_session(
    scratch,
) -> None:
    require_client_image()
    name, group = scratch.user, scratch.group
    await scratch.call("create_user", {"users": [{"username": name}]})
    await scratch.call("update_user", {"usernames": [name], "autologin": True})
    client = await scratch.connect(name, await scratch.autologin_profile(name))
    await scratch.call("create_group", {"name": group})
    await scratch.call("update_user", {"usernames": [name], "group": group})
    line = MSG_NOT_DISCONNECTED.format(name=name)

    # update_group does not block a group any more; block_group does.
    with pytest.raises(ToolError) as error:
        await scratch.call("update_group", {"name": group, "deny": True})
    assert str(error.value) == MSG_USE_BLOCK_GROUP

    # Through a move: the connected user goes into a second group that is blocked.
    await scratch.call("create_group", {"name": scratch.group2, "deny": True})
    seen: list[str] = []
    result = await scratch.call(
        "update_user", {"usernames": [name], "group": scratch.group2}, seen=seen
    )
    (item,) = result["items"]
    assert item["outcome"] == "done"
    # The second group is new as well, so the move has both lines.
    fresh = WARN_FRESH_GROUP.format(group=scratch.group2, name=name)
    assert item["warnings"] == [fresh, line]
    assert f"also: {line}" in seen[0] and "    deny: false -> true" in seen[0]
    assert "sessions" not in item["before"]
    assert client.running()

    # And through a reset: an own deny=false, then back to the group's value.
    await scratch.call("update_user", {"usernames": [name], "deny": False})
    seen.clear()
    result = await scratch.call(
        "update_user", {"usernames": [name], "reset_to_inherited": ["deny"]}, seen=seen
    )
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["warnings"] == [line]
    assert f"deny: false -> inherited ({scratch.group2} value: true)" in seen[0]
    assert (await scratch.user_record(name))["deny"]["value"] is True
    await asyncio.sleep(6)
    assert client.running() and len(await scratch.sessions(name)) == 1

    gone = await scratch.call("disconnect_vpn_sessions", {"usernames": [name]})
    assert gone["items"][0]["disconnected"] == 1 and client.wait_exited()


async def test_block_group_disconnects_the_members_it_blocks(scratch) -> None:
    require_client_image()
    plain, own_false, group = scratch.user, scratch.other, scratch.group
    await scratch.call(
        "create_user", {"users": [{"username": plain}, {"username": own_false}]}
    )
    await scratch.call(
        "update_user", {"usernames": [plain, own_false], "autologin": True}
    )
    await scratch.call("update_user", {"usernames": [own_false], "deny": False})
    # Members of a group created since the last restart cannot connect, so the
    # clients connect first and the users join the group afterwards.
    first = await scratch.connect(plain, await scratch.autologin_profile(plain))
    second = await scratch.connect(
        own_false, await scratch.autologin_profile(own_false)
    )
    await scratch.call("create_group", {"name": group})
    await scratch.call("update_user", {"usernames": [plain, own_false], "group": group})

    seen: list[str] = []
    result = await scratch.call("block_group", {"names": [group]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert item["disconnected"] == [plain]
    assert item["after"]["deny"] is True
    lines = seen[0].splitlines()
    assert f"    also: disconnects the VPN sessions of 1 member(s): {plain}" in lines
    assert (
        f"    also: not blocked, because they set deny=false themselves: {own_false}"
    ) in lines
    assert first.wait_exited(), first.log()[-600:]
    assert await scratch.sessions(plain) == []
    await asyncio.sleep(6)
    assert second.running() and len(await scratch.sessions(own_false)) == 1
    assert (await scratch.user_record(plain))["deny"]["value"] is True
    assert (await scratch.user_record(own_false))["deny"]["value"] is False
    assert [line["tool"] for line in scratch.live.audit()][-1] == "block_group"


async def test_two_groups_in_one_call_each_disconnect_their_own_members(
    scratch,
) -> None:
    """Each item disconnects the members of its own group."""
    require_client_image()
    first_user, second_user = scratch.user, scratch.other
    await scratch.call(
        "create_user", {"users": [{"username": first_user}, {"username": second_user}]}
    )
    await scratch.call(
        "update_user", {"usernames": [first_user, second_user], "autologin": True}
    )
    first = await scratch.connect(
        first_user, await scratch.autologin_profile(first_user)
    )
    second = await scratch.connect(
        second_user, await scratch.autologin_profile(second_user)
    )
    for group in (scratch.group, scratch.group2):
        await scratch.call("create_group", {"name": group})
    await scratch.call(
        "update_user", {"usernames": [first_user], "group": scratch.group}
    )
    await scratch.call(
        "update_user", {"usernames": [second_user], "group": scratch.group2}
    )

    result = await scratch.call(
        "block_group", {"names": [scratch.group, scratch.group2]}
    )
    one, two = result["items"]
    assert (one["outcome"], one["disconnected"]) == ("done", [first_user]), one
    assert (two["outcome"], two["disconnected"]) == ("done", [second_user]), two
    assert first.wait_exited(), first.log()[-600:]
    assert second.wait_exited(), second.log()[-600:]
    assert await scratch.sessions(first_user) == []
    assert await scratch.sessions(second_user) == []


async def test_remove_from_all_groups_leaves_the_user_in_no_group(scratch) -> None:
    require_client_image()
    name, group = scratch.user, scratch.group
    await scratch.call("create_user", {"users": [{"username": name}]})
    await scratch.call("update_user", {"usernames": [name], "autologin": True})
    client = await scratch.connect(name, await scratch.autologin_profile(name))
    await scratch.call("create_group", {"name": group})
    await scratch.call("update_user", {"usernames": [name], "group": group})
    assert (await scratch.user_record(name))["group"] == group

    seen: list[str] = []
    result = await scratch.call(
        "update_user", {"usernames": [name], "remove_from_all_groups": True}, seen=seen
    )
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["group"] is None
    assert item["warnings"] == [WARN_RECONNECT.format(name=name)]
    assert f"    group: {group} -> (no group)" in seen[0].splitlines()
    assert result["notes"] == [f"{NOTE_USERPROP_CACHE} {NOTE_GROUP_LEFT}"]
    assert (await scratch.user_record(name)).get("group") is None
    assert name not in ((await scratch.group_record(group)).get("members") or [])
    assert client.running()

    with pytest.raises(ToolError) as error:
        await scratch.call(
            "update_user", {"usernames": [name], "remove_from_all_groups": True}
        )
    assert str(error.value) == MSG_IN_NO_GROUP.format(name=name)


async def test_a_group_change_of_a_user_with_its_own_access_list_warns(scratch) -> None:
    name, group, other = scratch.user, scratch.group, scratch.other
    await scratch.call("create_group", {"name": group})
    await scratch.call("create_user", {"users": [{"username": name, "group": group}]})
    await scratch.call("create_user", {"users": [{"username": other, "group": group}]})
    await scratch.call(
        "modify_access_list",
        {"owner": name, "add": [{"subnet": "10.77.0.0/24", "allow": True}]},
    )
    await scratch.call(
        "modify_access_list",
        {"owner": group, "add": [{"subnet": "10.78.0.0/24", "allow": True}]},
    )

    result = await scratch.call(
        "update_user", {"usernames": [name, other], "remove_from_all_groups": True}
    )
    mine, theirs = result["items"]
    assert mine["outcome"] == theirs["outcome"] == "done", result
    assert mine["warnings"] == [WARN_ACCESS_LIST_POOL.format(name=name)]
    assert "warnings" not in theirs


async def test_a_reset_password_works_at_once_and_the_old_one_does_not(scratch) -> None:
    live, name = scratch.live, scratch.user
    # An administrator, so that a sign-in to the Web API shows the password works.
    created = await scratch.call(
        "create_user",
        {"users": [{"username": name, "generate_password": True, "admin": True}]},
    )
    old_path = Path(created["items"][0]["path"])
    old = old_path.read_text("utf-8").strip()

    seen: list[str] = []
    result = await scratch.call("reset_user_password", {"usernames": [name]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    path = Path(item["path"])
    new = path.read_text("utf-8").strip()
    assert new != old
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert result["notes"] == [NOTE_PASSWORD_RESET]
    audit = (live.tmp_path / "audit.jsonl").read_text("utf-8")
    for secret in (old, new):
        assert secret not in str(result) and secret not in seen[0]
        assert secret not in audit

    as_new = ClientHolder(
        settings_for(f"{live.name}.env", live.tmp_path / "new", user=name, password=new)
    ).get()
    assert (await as_new.get("/server/info"))["version"]
    as_old = ClientHolder(
        settings_for(f"{live.name}.env", live.tmp_path / "old", user=name, password=old)
    ).get()
    with pytest.raises(ToolError):
        await as_old.get("/server/info")
    path.unlink()
    old_path.unlink()

    own = live.settings.user
    with pytest.raises(ToolError) as error:
        await scratch.call("reset_user_password", {"usernames": [own]})
    assert str(error.value) == MSG_LOCKOUT.format(name=own)


async def test_an_mfa_reset_makes_the_next_sign_in_ask_for_a_new_set_up(
    scratch,
) -> None:
    live, name = scratch.live, scratch.user
    created = await scratch.call(
        "create_user",
        {"users": [{"username": name, "generate_password": True, "admin": True}]},
    )
    password_file = Path(created["items"][0]["path"])
    password = password_file.read_text("utf-8").strip()
    password_file.unlink()
    await scratch.call("update_user", {"usernames": [name], "totp": True})
    api = ClientHolder(live.settings).get()
    # Enrol the way the measurement did; the answer holds the secret and is dropped.
    await api.post(
        "/userprop/mfa/generate-secret",
        {"username": name, "reset_secret": True, "locked": True},
    )
    assert (await scratch.user_record(name))["mfa_status"] == "enrolled"

    def as_user():
        return ClientHolder(
            settings_for(
                f"{live.name}.env",
                live.tmp_path / os.urandom(3).hex(),
                user=name,
                password=password,
            )
        ).get()

    with pytest.raises(MfaRequiredError):
        await as_user().get("/server/info")

    seen: list[str] = []
    result = await scratch.call("reset_user_mfa", {"usernames": [name]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["mfa_status"] == "pending"
    assert item["after"]["totp_locked"] is False
    assert "    mfa_status: enrolled -> pending" in seen[0].splitlines()
    assert result["notes"] == [NOTE_MFA_RESET]
    assert "totp_secret" not in str(result)
    assert "totp_secret" not in (live.tmp_path / "audit.jsonl").read_text("utf-8")

    with pytest.raises(MfaEnrollmentRequiredError):
        await as_user().get("/server/info")

    with pytest.raises(ToolError) as error:
        await scratch.call("reset_user_mfa", {"usernames": [name]})
    assert str(error.value) == MSG_NO_MFA_TO_RESET.format(name=name)
    with pytest.raises(ToolError):
        await scratch.call("reset_user_mfa", {"usernames": [scratch.other]})
    assert await scratch.user_record(scratch.other) is None


async def test_a_member_of_a_new_group_cannot_connect_until_a_restart(scratch) -> None:
    """A canary for the note of create_group: when a newer Access Server lets the
    member in, this test fails and the note can go."""
    require_client_image()
    name, group = scratch.user, scratch.group
    await scratch.call("create_user", {"users": [{"username": name}]})
    await scratch.call("update_user", {"usernames": [name], "autologin": True})
    profile = await scratch.autologin_profile(name)
    first = await scratch.connect(name, profile)  # without a group it connects
    first.stop()
    for _ in range(40):
        if not await scratch.sessions(name):
            break
        await asyncio.sleep(0.5)
    await scratch.call("create_group", {"name": group})
    await scratch.call("update_user", {"usernames": [name], "group": group})
    refused = VpnClient(f"{first.name}-in-group", profile).start()
    scratch.clients.append(refused)
    assert refused.wait_exited(30), "a member of a new group connected"
    assert refused.refused()


async def test_mfa_for_the_own_account_needs_a_person_and_says_why(scratch) -> None:
    own = scratch.live.settings.user
    mfa_on = {"usernames": [own], "totp": True}
    with pytest.raises(ToolError, match=r"signs in with \(" + own + r"\)"):
        await scratch.auto("update_user", mfa_on)
    seen: list[str] = []
    with pytest.raises(ToolError) as declined:
        await scratch.call("update_user", mfa_on, answer="decline", seen=seen)
    assert str(declined.value) == MSG_CANCELLED
    assert f"Warning: {WARN_OWN_MFA.format(name=own)}" in seen[0]
    assert (await scratch.user_record(own))["totp"]["value"] is False


async def test_auto_keeps_a_group_with_a_member_and_without(scratch) -> None:
    group, name = scratch.group, scratch.user
    await scratch.call("create_group", {"name": group, "totp": True})
    await scratch.call("create_user", {"users": [{"username": name, "group": group}]})
    with pytest.raises(ToolError) as refused:
        await scratch.auto("delete_group", {"name": group})
    assert str(refused.value) == MSG_AUTO_LIMIT.format(reason=AUTO_DELETE)
    assert await scratch.group_record(group) is not None
    assert (await scratch.user_record(name))["totp"]["value"] is True
    # A person can still approve it; a group without members stays in auto too.
    deleted = await scratch.call("delete_group", {"name": group})
    assert deleted["items"][0]["outcome"] == "done"
    await scratch.call("create_group", {"name": group, "totp": True})
    with pytest.raises(ToolError) as refused:
        await scratch.auto("delete_group", {"name": group})
    assert str(refused.value) == MSG_AUTO_LIMIT.format(reason=AUTO_DELETE)
    assert await scratch.group_record(group) is not None
    emptied = await scratch.call("delete_group", {"name": group})
    assert emptied["items"][0]["outcome"] == "done"


async def test_a_move_into_a_group_created_since_the_restart_warns_or_is_refused(
    scratch,
) -> None:
    name, other, group = scratch.user, scratch.other, scratch.group
    await scratch.call("create_group", {"name": group})
    await scratch.call("create_user", {"users": [{"username": name}]})
    seen: list[str] = []
    moved = await scratch.call(
        "update_user", {"usernames": [name], "group": group}, seen=seen
    )
    line = WARN_FRESH_GROUP.format(group=group, name=name)
    assert f"also: {line}" in seen[0]
    assert moved["items"][0]["outcome"] == "done"
    assert moved["items"][0]["warnings"] == [line]

    await scratch.call("create_user", {"users": [{"username": other}]})
    for tool, args in (
        ("update_user", {"usernames": [other], "group": group}),
        ("create_user", {"users": [{"username": f"{other}2", "group": group}]}),
    ):
        with pytest.raises(ToolError) as refused:
            await scratch.auto(tool, args)
        assert "Action blocked in automatic approval mode: group" in str(
            refused.value
        ), tool
    assert str(refused.value) == MSG_AUTO_FRESH_GROUP.format(
        group=group, name=f"{other}2"
    )
    assert await scratch.user_record(f"{other}2") is None

    # A group that was there at the last restart: no line, and auto mode does it.
    back = await scratch.auto("update_user", {"usernames": [name], "group": "staff"})
    assert back["items"][0]["outcome"] == "done"
    assert "warnings" not in back["items"][0]


async def test_a_move_of_a_connected_user_says_the_session_keeps_the_old_access(
    scratch,
) -> None:
    require_client_image()
    name = scratch.user
    await scratch.call("create_user", {"users": [{"username": name}]})
    await scratch.call("update_user", {"usernames": [name], "autologin": True})
    profile = await scratch.autologin_profile(name)
    client = await scratch.connect(name, profile)
    seen: list[str] = []
    moved = await scratch.call(
        "update_user", {"usernames": [name], "group": "staff"}, seen=seen
    )
    line = WARN_RECONNECT.format(name=name)
    assert f"also: {line}" in seen[0]
    assert moved["items"][0]["warnings"] == [line]
    assert client.running() and len(await scratch.sessions(name)) == 1
