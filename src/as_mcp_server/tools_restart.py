"""Write-mode tool that restarts Access Server: `warm_restart`.

Decided on 2026-11-18: no write tool restarts the server by itself. The
administrator asks for the restart and approves it, also in automatic approval
mode. Measured on 3.1.0 and 3.2.4: `POST /server/restart?restartMode=warm` answers
200 `{}`, makes a group created since the last restart accept its members, and
answers 400 when the firewall configuration has errors. A connected client can be
told to reconnect by a warm restart; the AS team names changed access rules and
split-tunnel routes as causes. A session of a user who was moved to another group
is not moved by it (AS-1644).

In a cluster a restart reaches one node only, and the other nodes keep waiting
for theirs (AS team, 2026-12-09). Measured on a two-node cluster of 3.2.4: the
request with the header of a node restarts that node and no other, and
`/server/status` with the header gives the restart time of that node. So every
node is one item of the call, restarted one after another.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError

from as_mcp_server.client import AccessServerClient
from as_mcp_server.cluster import cluster_nodes
from as_mcp_server.preview import PreviewItem
from as_mcp_server.texts import (
    MSG_NO_NODE_ANSWERS,
    MSG_RESTART_NEEDS_PROMPT,
    NOTE_NODE_NOT_RESTARTED,
    NOTE_RESTARTED,
    NOTE_RESTARTED_NODES,
)
from as_mcp_server.writes import (
    DESTRUCTIVE,
    RESULT_HELP,
    Own,
    Partial,
    Plan,
    WriteDeps,
    last_restarted,
    run_write,
)

TOOLS = ("warm_restart",)
TARGET = "Access Server"
RESTART = "/server/restart?restartMode=warm"
RESTART_TIMEOUT = 120.0
# How long to wait for /server/status to show the new restart time.
SETTLE_POLLS = 10
POLL_SECONDS = 1.0


def _node(item: str) -> str | None:
    """The node an item stands for; None is the server that is in no cluster."""
    return None if item == TARGET else item


async def _client_count(client: AccessServerClient, node: str | None = None) -> int:
    status = await client.get("/vpn/status", node=node)
    clients = status.get("vpn_clients") if isinstance(status, dict) else None
    if not isinstance(clients, list):
        raise ToolError("Access Server returned no list of VPN sessions.")
    return len(clients)


@dataclass
class _WarmRestart:
    tool: str = "warm_restart"
    action: str = "Warm restart"
    note: str = NOTE_RESTARTED
    needs_output_dir: bool = False
    always_ask: bool = True
    msg_no_elicitation: str = MSG_RESTART_NEEDS_PROMPT
    # Cluster nodes that did not answer: named in the question, not restarted.
    silent: tuple[str, ...] = ()
    _clients: dict[str, int] = field(default_factory=dict)
    _before: dict[str, Any] = field(default_factory=dict)

    def key(self, item: str) -> str:
        return item

    def target(self, item: str) -> str:
        return item if item == TARGET else f"{TARGET} node {item}"

    async def read(self, client: AccessServerClient, item: str) -> dict[str, Any]:
        # The number of clients is shown, not compared: it changes by itself.
        self._clients[item] = await _client_count(client, _node(item))
        return {"last_restarted": await last_restarted(client, _node(item))}

    def plan(self, item: str, before: dict[str, Any], own: Own) -> Plan:
        self._before[item] = before["last_restarted"]
        return Plan(
            PreviewItem(
                self.target(item),
                {"last restart": (self._before[item], "now")},
                (
                    f"{self._clients[item]} connected VPN client(s) can be "
                    "disconnected and have to reconnect",
                    "groups created since the last restart start to work",
                    *(
                        f"cluster node {node} does not answer and is not restarted"
                        for node in self.silent
                    ),
                ),
            )
        )

    async def apply(
        self, client: AccessServerClient, item: str, before: dict[str, Any]
    ) -> dict[str, Any]:
        await client.post(RESTART, timeout=RESTART_TIMEOUT, node=_node(item))
        return {"clients_connected_before": self._clients[item]}

    async def verify(self, client: AccessServerClient, item: str) -> dict[str, Any]:
        for attempt in range(SETTLE_POLLS):
            if attempt:
                await asyncio.sleep(POLL_SECONDS)
            try:
                now = await last_restarted(client, _node(item))
            except ToolError:
                continue
            if now != self._before[item]:
                return {"last_restarted": now}
        raise Partial(
            ["restart requested"],
            "Access Server accepted the restart but does not show a new restart "
            "time; check get_server_status before asking again",
        )


def register_restart_tools(mcp: FastMCP, deps: WriteDeps) -> None:
    @mcp.tool(
        name="warm_restart",
        description=(
            "Warm restart of Access Server, so that changes that wait for a "
            "restart take effect: a group created since the last restart starts "
            "to accept the VPN connections of its members, an access list "
            "changed since then starts to apply, and a user with an access list "
            "of its own whose group was changed stops getting a VPN address from "
            "the pool it had. Domain rules do not wait for a restart. A user "
            "moved to another group needs it only for that address pool: the "
            "user gets the other values of that group at the next connection, "
            "and a restart does not move a running session to the new group. "
            "Call it only when "
            "the user asks for a restart, or agrees after a tool said one is "
            "needed; never decide it yourself and never call it after every "
            "change. The administrator is always asked for approval, also in "
            "automatic approval mode; an app that cannot show the approval "
            "prompt cannot restart. Connected VPN clients can be disconnected "
            "and have to reconnect; the approval question says how many are "
            "connected. In a cluster every node is restarted, one after another, "
            "each as an item of its own; a node that does not answer is named "
            "and not restarted. No parameters." + RESULT_HELP
        ),
        annotations=DESTRUCTIVE,
        tags={"write"},
    )
    async def warm_restart(ctx: Context) -> Any:
        client = deps.holder.get()
        nodes = await cluster_nodes(client)
        if not nodes:
            return await run_write(ctx, deps, _WarmRestart(), [TARGET], {})
        answering: list[str] = []
        for node in nodes:
            try:
                await last_restarted(client, node)
            except ToolError:
                continue
            answering.append(node)
        silent = tuple(node for node in nodes if node not in answering)
        if not answering:
            raise ToolError(MSG_NO_NODE_ANSWERS)
        if not silent:
            return await run_write(ctx, deps, _WarmRestart(), answering, {})
        op = _WarmRestart(note=NOTE_RESTARTED_NODES, silent=silent)
        result = await run_write(ctx, deps, op, answering, {})
        if isinstance(result, dict):
            # The node that was left out comes first: the rest is true only without it.
            result["notes"] = [
                *(NOTE_NODE_NOT_RESTARTED.format(node=node) for node in silent),
                *result.get("notes", []),
            ]
            result["items"] = [
                *result.get("items", []),
                *(
                    {
                        "target": op.target(node),
                        "outcome": "not attempted",
                        "before": None,
                        "after": None,
                        "detail": "the node did not answer",
                    }
                    for node in silent
                ),
            ]
        return result
