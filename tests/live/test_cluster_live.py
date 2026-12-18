"""The cluster of two nodes from dev/compose.yaml (profile `cluster`, dev/README.md).
The server signs in to node 1 and the VPN client connects to node 2, so every test
fails when the server asks only its own node.

Skipped unless both nodes run and dev/.local/cluster.env names the admin of node 1."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError

from as_mcp_server.texts import (
    MSG_CHANGED,
    MSG_NO_SUCH_NODE,
    MSG_NODE_DOWN,
    MSG_NODE_NEEDED,
    NOTE_NODE_NOT_RESTARTED,
    NOTE_RESTARTED_NODES,
)
from tests.conftest import call_tool
from tests.live.conftest import LOCAL, read_env_file, settings_for
from tests.live.test_writes_live import Connected, Live, sacli
from tests.live.vpn_clients import docker, for_the_stand, require_client_image

NODE_1, NODE_2 = "as-c1", "as-c2"
USER = "live-cluster-user"
GROUP = "live-cluster-group"
ENV = "cluster.env"


def require_cluster() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker is needed for the cluster stand")
    for node in (NODE_1, NODE_2):
        state = docker("inspect", "-f", "{{.State.Running}}", node)
        if state.stdout.strip() != "true":
            pytest.skip(f"the cluster stand is not running ({node}); see dev/README.md")
    env = LOCAL / ENV
    if not env.exists() or "OPENVPN_AS_URL" not in read_env_file(env):
        pytest.skip(f"dev/.local/{ENV} has no OPENVPN_AS_URL; see dev/README.md")


class OnNode2(Connected):
    async def sessions(self) -> list[dict]:
        status = await self.live.call("get_active_vpn_connections")
        return [s for s in status["vpn_clients"] if s["username"] == USER]


@pytest.fixture
async def cluster(tmp_path: Path):
    """A throwaway user of the cluster with an autologin profile that connects to
    node 2; the user and its profiles are gone afterwards."""
    require_cluster()
    require_client_image()
    live = Live(NODE_1, settings_for(ENV, tmp_path), tmp_path)
    for key, value in (("type", "user_connect"), ("prop_autologin", "true")):
        sacli(NODE_1, "--user", USER, "--key", key, "--value", value, "UserPropPut")
    user: OnNode2 | None = None
    try:
        made = await live.call(
            "create_connection_profile",
            {"usernames": [USER], "profile_type": "autologin"},
        )
        profile = for_the_stand(Path(made["items"][0]["path"]), NODE_2, tmp_path)
        user = OnNode2(live, profile)
        yield user
    finally:
        if user is not None:
            for client in user.clients:
                client.stop()
            for _ in range(40):
                if not await user.sessions():
                    break
                await asyncio.sleep(0.5)
        if await live.profiles(USER):
            await live.call("delete_connection_profiles", {"username": USER})
        with contextlib.suppress(subprocess.CalledProcessError):  # deleted by the test
            sacli(NODE_1, "--user", USER, "UserPropDelAll")


async def test_the_list_shows_a_client_of_the_other_node_with_its_node(cluster) -> None:
    await cluster.connect()
    (session,) = await cluster.sessions()
    assert session["node"] == NODE_2
    status = await cluster.live.call("get_active_vpn_connections")
    assert "nodes_not_answering" not in status


async def test_block_user_ends_a_session_on_the_other_node(cluster) -> None:
    live = cluster.live
    client = await cluster.connect()
    seen: list[str] = []
    result = await live.call("block_user", {"usernames": [USER]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 1
    assert "disconnects 1 active session(s)" in seen[0]
    assert client.wait_exited(), client.log()[-600:]
    assert await cluster.sessions() == []


async def test_disconnect_by_username_ends_a_session_on_the_other_node(cluster) -> None:
    client = await cluster.connect()
    result = await cluster.live.call("disconnect_vpn_sessions", {"usernames": [USER]})
    (item,) = result["items"]
    assert item["outcome"] == "done" and item["disconnected"] == 1
    assert client.wait_exited(), client.log()[-600:]
    assert await cluster.sessions() == []


class StopsNode2(list):
    """The questions the approval prompt showed. Node 2 is stopped when the first
    one arrives: after the preview and before the write."""

    def append(self, text: str) -> None:
        super().append(text)
        docker("stop", "-t", "10", NODE_2, check=True)


async def node_2_back(live: Live) -> None:
    docker("start", NODE_2, check=True)
    end = time.monotonic() + 180
    while time.monotonic() < end:
        # Node 1 may have been restarted too: its web port is closed for some seconds.
        with contextlib.suppress(ToolError):
            status = await live.call("get_active_vpn_connections")
            if "nodes_not_answering" not in status:
                return
        await asyncio.sleep(3)
    raise AssertionError(f"{NODE_2} did not come back")


@pytest.fixture
async def group(cluster):
    """The user of the cluster in a group of its own. Members of a group created
    since the last restart cannot connect, so tests connect before they use it."""

    async def join() -> str:
        await cluster.live.call("create_group", {"name": GROUP})
        await cluster.live.call("update_user", {"usernames": [USER], "group": GROUP})
        return GROUP

    try:
        yield join
    finally:
        with contextlib.suppress(subprocess.CalledProcessError):
            sacli(NODE_1, "--user", USER, "--key", "conn_group", "UserPropDel")
        with contextlib.suppress(subprocess.CalledProcessError):
            sacli(NODE_1, "--user", GROUP, "UserPropDelAll")


async def test_block_group_ends_a_session_on_the_other_node(cluster, group) -> None:
    live = cluster.live
    client = await cluster.connect()
    name = await group()
    seen: list[str] = []
    result = await live.call("block_group", {"names": [name]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert item["disconnected"] == [USER]
    assert f"disconnects the VPN sessions of 1 member(s): {USER}" in seen[0]
    assert client.wait_exited(), client.log()[-600:]
    assert await cluster.sessions() == []


async def test_delete_user_ends_a_session_on_the_other_node(cluster) -> None:
    live = cluster.live
    client = await cluster.connect()
    seen: list[str] = []
    result = await live.call("delete_user", {"usernames": [USER]}, seen=seen)
    (item,) = result["items"]
    assert item["outcome"] == "done", item
    assert item["deleted_profiles"] == 1 and item["disconnected"] == 1
    assert "disconnects 1 active session(s)" in seen[0]
    assert client.wait_exited(), client.log()[-600:]
    assert await cluster.sessions() == []
    assert (await live.call("list_users", {"usernames": [USER]}))["profiles"] == []


async def test_a_node_stopped_before_the_call_makes_block_and_delete_partial(
    cluster, group
) -> None:
    live = cluster.live
    name = await group()
    docker("stop", "-t", "10", NODE_2, check=True)
    try:
        blocked = await live.call("block_group", {"names": [name]})
        (item,) = blocked["items"]
        assert item["outcome"] == "partial", item
        assert MSG_NODE_DOWN.format(node=NODE_2) in item["detail"]
        assert "(done: deny set)" in item["detail"]
        assert item["after"]["deny"] is True

        deleted = await live.call("delete_user", {"usernames": [USER]})
        (item,) = deleted["items"]
        assert item["outcome"] == "partial", item
        assert MSG_NODE_DOWN.format(node=NODE_2) in item["detail"]
        assert "(done: connection profiles deleted, user deleted)" in item["detail"]
        assert (await live.call("list_users", {"usernames": [USER]}))["profiles"] == []
    finally:
        await node_2_back(live)


async def test_a_node_stopped_after_the_preview_of_block_group_is_named(
    cluster, group
) -> None:
    live = cluster.live
    await cluster.connect()
    name = await group()
    seen = StopsNode2()
    try:
        result = await live.call("block_group", {"names": [name]}, seen=seen)
        (item,) = result["items"]
        assert f"disconnects the VPN sessions of 1 member(s): {USER}" in seen[0]
        assert item["outcome"] == "partial", item
        assert MSG_NODE_DOWN.format(node=NODE_2) in item["detail"]
        assert item["after"]["deny"] is True
    finally:
        await node_2_back(live)


async def test_a_node_stopped_after_the_preview_of_delete_user_stops_the_delete(
    cluster,
) -> None:
    live = cluster.live
    await cluster.connect()
    seen = StopsNode2()
    try:
        with pytest.raises(ToolError) as refused:
            await live.call("delete_user", {"usernames": [USER]}, seen=seen)
        assert "disconnects 1 active session(s)" in seen[0]
        assert str(refused.value) == MSG_CHANGED
        (user,) = (await live.call("list_users", {"usernames": [USER]}))["profiles"]
        assert user["deny"]["value"] is False
    finally:
        await node_2_back(live)


async def test_a_single_session_needs_the_right_node(cluster) -> None:
    live = cluster.live
    client = await cluster.connect()
    (session,) = await cluster.sessions()
    target = {"daemon_id": session["daemon_id"], "client_id": session["client_id"]}
    with pytest.raises(ToolError) as no_node:
        await call_tool(live.auto, "disconnect_vpn_sessions", {"sessions": [target]})
    assert str(no_node.value) == MSG_NODE_NEEDED
    with pytest.raises(ToolError) as unknown:
        await call_tool(
            live.auto,
            "disconnect_vpn_sessions",
            {"sessions": [target | {"node": "no-such-node"}]},
        )
    assert str(unknown.value) == MSG_NO_SUCH_NODE.format(node="no-such-node")
    assert client.running() and len(await cluster.sessions()) == 1

    result = await call_tool(
        live.auto,
        "disconnect_vpn_sessions",
        {"sessions": [target | {"node": NODE_2}]},
    )
    (item,) = result["items"]
    assert item["outcome"] == "done"
    assert item["target"].endswith(f"on {NODE_2}")
    assert client.wait_exited(), client.log()[-600:]
    assert await cluster.sessions() == []


@pytest.mark.slow
async def test_a_stopped_node_is_named_and_the_block_is_saved(cluster) -> None:
    live = cluster.live
    docker("stop", "-t", "10", NODE_2, check=True)
    try:
        status = await live.call("get_active_vpn_connections")
        assert status["nodes_not_answering"] == [NODE_2]
        with pytest.raises(ToolError) as refused:
            await live.call("disconnect_vpn_sessions", {"usernames": [USER]})
        assert str(refused.value) == MSG_NODE_DOWN.format(node=NODE_2)
        result = await live.call("block_user", {"usernames": [USER]})
        (item,) = result["items"]
        assert item["outcome"] == "partial"
        assert MSG_NODE_DOWN.format(node=NODE_2) in item["detail"]
        (user,) = (await live.call("list_users", {"usernames": [USER]}))["profiles"]
        assert user["deny"]["value"] is True
        seen: list[str] = []
        restart = await live.call("warm_restart", seen=seen)
        assert f"cluster node {NODE_2} does not answer and is not restarted" in seen[0]
        assert [(i["target"], i["outcome"]) for i in restart["items"]] == [
            (f"Access Server node {NODE_1}", "done"),
            (f"Access Server node {NODE_2}", "not attempted"),
        ]
        assert restart["notes"][0] == NOTE_NODE_NOT_RESTARTED.format(node=NODE_2)
        assert NOTE_RESTARTED_NODES in restart["notes"]
    finally:
        await node_2_back(live)


@pytest.mark.slow
async def test_a_warm_restart_restarts_every_node(cluster) -> None:
    result = await cluster.live.call("warm_restart")
    assert [(i["target"], i["outcome"]) for i in result["items"]] == [
        (f"Access Server node {NODE_1}", "done"),
        (f"Access Server node {NODE_2}", "done"),
    ]
    for item in result["items"]:
        assert item["after"]["last_restarted"] != item["before"]["last_restarted"]
    first, second = (i["after"]["last_restarted"] for i in result["items"])
    assert first != second  # each node reports its own restart time
