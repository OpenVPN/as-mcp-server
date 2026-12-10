"""Cluster nodes: each node knows only its own VPN sessions.

A request with the header `X-OpenVPN-AS-Node` is forwarded by the connected node
to the named one. Measured on a two-node cluster of 3.2.4: a node that is down, or
a name the cluster does not know, answers 500, not the documented 502.
"""

from __future__ import annotations

from typing import Any

from fastmcp.exceptions import ToolError

from as_mcp_server.client import AccessServerClient, NotFoundError


async def cluster_nodes(client: AccessServerClient) -> list[str]:
    """The names of the cluster nodes; empty on a server that is in no cluster."""
    try:
        answer = await client.get("/cluster/nodes/list")
    except NotFoundError:
        return []
    nodes = answer.get("nodes") if isinstance(answer, dict) else None
    return sorted(str(name) for name in nodes) if isinstance(nodes, dict) else []


async def vpn_status(client: AccessServerClient) -> Any:
    """`/vpn/status` of a single server as it is. In a cluster: the clients of
    every node that answers, each with `node`, the daemons per node, and
    `nodes_not_answering` when a node did not answer."""
    nodes = await cluster_nodes(client)
    if not nodes:
        return await client.get("/vpn/status")
    clients: list[Any] = []
    daemons: dict[str, Any] = {}
    down: list[str] = []
    for node in nodes:
        try:
            status = await client.get("/vpn/status", node=node)
        except ToolError:
            down.append(node)
            continue
        listed = status.get("vpn_clients") if isinstance(status, dict) else None
        for session in listed if isinstance(listed, list) else []:
            clients.append(
                {**session, "node": node} if isinstance(session, dict) else session
            )
        daemons[node] = status.get("vpn_daemons") if isinstance(status, dict) else None
    result: dict[str, Any] = {"vpn_clients": clients, "vpn_daemons": daemons}
    if down:
        result["nodes_not_answering"] = down
    return result
