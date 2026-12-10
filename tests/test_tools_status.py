"""Status tools hit one endpoint each and pass the server's JSON through unchanged."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastmcp import Client

from as_mcp_server.client import redact
from tests.conftest import body_of, load_fixture
from tests.test_server import server_for

pytestmark = pytest.mark.usefixtures("clean_env")


@pytest.mark.parametrize(
    ("tool", "method", "path", "fixture"),
    [
        ("get_server_status", "GET", "/api/server/status", "server_status"),
        ("get_server_info", "GET", "/api/server/info", "server_info"),
        ("get_active_vpn_connections", "GET", "/api/vpn/status", "vpn_status"),
        ("get_license_info", "GET", "/api/license/info", "license_info_subscription"),
    ],
)
async def test_parameterless_tools_return_the_endpoint_body(
    tmp_path: Path, tool: str, method: str, path: str, fixture: str
) -> None:
    status, body = load_fixture(fixture)
    mcp, router = server_for(tmp_path, {(method, path): (status, body)})
    async with Client(mcp) as client:
        result = (await client.call_tool(tool, {})).structured_content
    assert result == redact(body)
    request = router.sent(method, path)[-1]
    assert request.headers["X-OpenVPN-As-AuthToken"] == "SESS_TOKEN_test"


async def test_license_info_is_passed_through_for_unlicensed_servers_too(
    tmp_path: Path,
) -> None:
    status, body = load_fixture("license_info_unlicensed")
    mcp, _ = server_for(tmp_path, {("GET", "/api/license/info"): (status, body)})
    async with Client(mcp) as client:
        result = (await client.call_tool("get_license_info", {})).structured_content
    assert result == {"licensing_type": "unlicensed", "current_cc": 0, "max_cc": 2}


async def test_status_overview_sends_an_empty_names_list_by_default(
    tmp_path: Path,
) -> None:
    status, body = load_fixture("status_overview")
    mcp, router = server_for(
        tmp_path, {("POST", "/api/helper/status-overview"): (status, body)}
    )
    async with Client(mcp) as client:
        result = (await client.call_tool("get_status_overview", {})).structured_content
    assert result == body
    assert body_of(router.sent("POST", "/api/helper/status-overview")[0]) == {
        "names": []
    }


async def test_status_overview_forwards_requested_configuration_keys(
    tmp_path: Path,
) -> None:
    status, body = load_fixture("status_overview_with_names")
    mcp, router = server_for(
        tmp_path, {("POST", "/api/helper/status-overview"): (status, body)}
    )
    async with Client(mcp) as client:
        result = (
            await client.call_tool(
                "get_status_overview",
                {"config_names": ["host.name", "vpn.server.daemon.enable"]},
            )
        ).structured_content
    assert result["configuration_items"]["total"] == 2
    assert body_of(router.sent("POST", "/api/helper/status-overview")[0]) == {
        "names": ["host.name", "vpn.server.daemon.enable"]
    }


async def test_only_status_overview_takes_a_parameter_and_it_is_optional(
    tmp_path: Path,
) -> None:
    mcp, _ = server_for(tmp_path, {})
    async with Client(mcp) as client:
        tools = {tool.name: tool for tool in await client.list_tools()}
    for name in (
        "get_server_status",
        "get_server_info",
        "get_active_vpn_connections",
        "get_license_info",
    ):
        assert tools[name].input_schema.get("properties", {}) == {}, name
    assert set(tools["get_status_overview"].input_schema["properties"]) == {
        "config_names"
    }
    assert "required" not in tools["get_status_overview"].input_schema


def _cluster_routes(down: str | None = None) -> dict:
    def status(request: httpx.Request) -> httpx.Response:
        node = request.headers.get("X-OpenVPN-AS-Node")
        if node is None or node == down:
            return httpx.Response(500, json={"detail": "Internal server error"})
        return httpx.Response(
            200,
            json={
                "vpn_clients": [{"username": f"user-on-{node}", "client_id": 0}],
                "vpn_daemons": {"openvpn_1": {"node": node}},
            },
        )

    return {
        ("GET", "/api/cluster/nodes/list"): (200, {"nodes": {"n1": {}, "n2": {}}}),
        ("GET", "/api/vpn/status"): status,
    }


async def test_connections_of_every_cluster_node_are_listed_with_the_node(
    tmp_path: Path,
) -> None:
    mcp, _ = server_for(tmp_path, _cluster_routes())
    async with Client(mcp) as client:
        result = (
            await client.call_tool("get_active_vpn_connections", {})
        ).structured_content
    assert result == {
        "vpn_clients": [
            {"username": "user-on-n1", "client_id": 0, "node": "n1"},
            {"username": "user-on-n2", "client_id": 0, "node": "n2"},
        ],
        "vpn_daemons": {
            "n1": {"openvpn_1": {"node": "n1"}},
            "n2": {"openvpn_1": {"node": "n2"}},
        },
    }


async def test_a_cluster_node_that_does_not_answer_is_named_in_the_connections(
    tmp_path: Path,
) -> None:
    mcp, _ = server_for(tmp_path, _cluster_routes(down="n2"))
    async with Client(mcp) as client:
        result = (
            await client.call_tool("get_active_vpn_connections", {})
        ).structured_content
    assert [c["username"] for c in result["vpn_clients"]] == ["user-on-n1"]
    assert result["nodes_not_answering"] == ["n2"]


async def test_a_single_server_lists_connections_without_a_node_header(
    tmp_path: Path,
) -> None:
    status, body = load_fixture("vpn_status")
    routes = {
        ("GET", "/api/cluster/nodes/list"): (200, {"nodes": {}}),
        ("GET", "/api/vpn/status"): (status, body),
    }
    mcp, router = server_for(tmp_path, routes)
    async with Client(mcp) as client:
        result = (
            await client.call_tool("get_active_vpn_connections", {})
        ).structured_content
    assert result == redact(body)
    assert not [r for r in router.requests if "X-OpenVPN-AS-Node" in r.headers]
