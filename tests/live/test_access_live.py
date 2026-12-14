"""modify_access_list against both real servers. The traffic test reaches the hosts
of the probe network from an OpenVPN client; a changed access list applies only after
a warm restart, so that test restarts twice and is marked slow."""

from __future__ import annotations

import asyncio
import re

import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult
from fastmcp.exceptions import ToolError

from as_mcp_server.client import AccessServerClient, ClientHolder
from as_mcp_server.texts import (
    AUTO_ACCESS,
    MSG_AUTO_LIMIT,
    MSG_CHANGED,
    MSG_DUPLICATE_ENTRY,
    MSG_LAST_OWNER,
    MSG_NO_SUCH_RULESET,
    MSG_NOT_WRITABLE,
    NOTE_ACCESS_LIST_RESTART,
    NOTE_DOMAIN_DENY,
    NOTE_DOMAIN_RULES,
)
from as_mcp_server.tools_access_write import MSG_DEFAULT_OWNER, MSG_RULESET_NOTHING
from tests.conftest import MODES
from tests.live.conftest import STAND_VERSIONS
from tests.live.probe import NAME_T1, NAME_T2, T1, T2, Probe
from tests.live.test_users_groups_live import scratch  # noqa: F401  (the fixture)
from tests.live.test_writes_live import sacli
from tests.live.vpn_clients import require_client_image

WAIT_AFTER_RESTART = 75
NETWORK = {"subnet": "10.77.0.0/24", "allow": True}
HOST_T1 = {"subnet": T1, "allow": False}


async def every_list(scratch) -> list[dict]:  # noqa: F811
    return (await scratch.call("list_access_lists"))["profiles"]


async def labels(scratch, owner: str, kind: str) -> list[str]:  # noqa: F811
    key = "usernames" if kind == "user" else "group_names"
    found = await scratch.call("list_access_lists", {key: [owner]})
    return [
        f"{'allow' if p['access_route']['accept'] else 'deny'} "
        f"{p['access_route']['type']}"
        + (
            f" {p['access_route']['subnet']['netip']}"
            f"/{p['access_route']['subnet']['prefix_length']}"
            if "subnet" in p["access_route"]
            else ""
        )
        for p in found["profiles"]
        if p["type"] == "access_to_ipv4"
    ]


async def restart_and_connect(scratch, profile) -> Probe:  # noqa: F811
    """A warm restart applies the list; a client connected after it gets it."""
    for client in scratch.clients:
        client.stop()
    restarted = await scratch.call("warm_restart")
    assert restarted["items"][0]["outcome"] == "done", restarted
    await asyncio.sleep(WAIT_AFTER_RESTART)
    client = await scratch.connect(scratch.user, profile)
    return Probe(client.name)


@pytest.mark.slow
async def test_a_deny_for_one_host_in_front_of_an_allow_blocks_only_that_host(
    scratch,  # noqa: F811
) -> None:
    require_client_image()
    name = scratch.user
    before = await every_list(scratch)
    await scratch.call("create_user", {"users": [{"username": name}]})
    await scratch.call("update_user", {"usernames": [name], "autologin": True})
    profile = await scratch.autologin_profile(name)

    allowed = await scratch.call(
        "modify_access_list", {"owner": name, "add": [NETWORK]}
    )
    (item,) = allowed["items"]
    assert item["outcome"] == "done", item
    digest = item["before"].pop("access_list_digest")
    assert item["before"] == {"kind": "user", "access_list": [], "default_via": "nat"}
    assert len(digest) == 16 and digest != item["after"]["access_list_digest"]
    assert item["after"]["access_list"] == ["allow 10.77.0.0/24 (nat)"]
    assert NOTE_ACCESS_LIST_RESTART in allowed["notes"]

    seen: list[str] = []
    denied = await scratch.call(
        "modify_access_list", {"owner": name, "add": [HOST_T1]}, seen=seen
    )
    (item,) = denied["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["access_list"] == [
        "deny 10.77.0.10/32 (nat)",
        "allow 10.77.0.0/24 (nat)",
    ]
    lines = seen[0].splitlines()
    order = lines.index("    order after the change:")
    assert lines[order + 1 : order + 3] == [
        "      1. deny 10.77.0.10/32 (nat)",
        "      2. allow 10.77.0.0/24 (nat)",
    ]
    assert await labels(scratch, name, "user") == [
        "deny nat 10.77.0.10/32",
        "allow nat 10.77.0.0/24",
    ]

    probe = await restart_and_connect(scratch, profile)
    assert not probe.ping(T1)
    assert not probe.http(T1, 8080)
    assert probe.ping(T2)
    assert probe.http(T2, 8080)

    removed = await scratch.call(
        "modify_access_list", {"owner": name, "remove": [HOST_T1, NETWORK]}
    )
    (item,) = removed["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["access_list"] == []
    assert await every_list(scratch) == before

    probe = await restart_and_connect(scratch, profile)
    assert not probe.ping(T1)
    assert not probe.ping(T2)
    assert not probe.http(T2, 8080)

    audit = [(line["tool"], line["outcome"]) for line in scratch.live.audit()]
    assert audit.count(("modify_access_list", "applied")) == 3
    assert audit.count(("warm_restart", "applied")) == 2


async def test_a_group_list_keeps_services_and_refuses_what_it_cannot_write(
    scratch,  # noqa: F811
) -> None:
    group = scratch.group
    before = await every_list(scratch)
    await scratch.call("create_group", {"name": group})
    entry = {
        **NETWORK,
        "via": "route",
        "services": [
            {"protocol": "tcp", "port": 8080, "end_port": 8081},
            {"protocol": "icmp", "icmp_type": "icmp-echo-request"},
        ],
    }
    label = "allow 10.77.0.0/24 tcp/8080-8081, icmp-echo-request (route)"

    added = await scratch.call("modify_access_list", {"owner": group, "add": [entry]})
    (item,) = added["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["kind"] == "group"
    assert item["after"]["access_list"] == [label]

    with pytest.raises(ToolError) as error:
        await scratch.call("modify_access_list", {"owner": group, "add": [entry]})
    assert str(error.value) == MSG_DUPLICATE_ENTRY.format(owner=group, entry=label)
    with pytest.raises(ToolError) as error:
        await scratch.auto("modify_access_list", {"owner": group, "add": [HOST_T1]})
    assert str(error.value) == MSG_AUTO_LIMIT.format(reason=AUTO_ACCESS)
    with pytest.raises(ToolError) as error:
        await scratch.call(
            "modify_access_list", {"owner": "__DEFAULT__", "add": [NETWORK]}
        )
    assert str(error.value) == MSG_DEFAULT_OWNER
    with pytest.raises(ToolError) as error:
        await scratch.call(
            "modify_access_list", {"owner": f"{group}-x", "add": [NETWORK]}
        )
    assert "There is no user or group named" in str(error.value)

    # The Web API cannot write class `all`; sacli can. A deny in front of the
    # network would rewrite it, so the change is refused and nothing is written.
    sacli(
        scratch.live.name,
        "--user",
        group,
        "--key",
        "access_to.1",
        "--value",
        "+ALL",
        "UserPropPut",
    )
    assert await labels(scratch, group, "group") == [
        "allow route 10.77.0.0/24",
        "allow all",
    ]
    with pytest.raises(ToolError) as error:
        await scratch.call(
            "modify_access_list",
            {"owner": group, "add": [{**HOST_T1, "via": "route"}]},
        )
    assert str(error.value) == MSG_NOT_WRITABLE.format(owner=group, entry="allow all")
    assert await labels(scratch, group, "group") == [
        "allow route 10.77.0.0/24",
        "allow all",
    ]

    # Removing the network leaves `all` where it is: it is not rewritten.
    removed = await scratch.call(
        "modify_access_list", {"owner": group, "remove": [entry]}
    )
    (item,) = removed["items"]
    assert item["outcome"] == "done", item
    assert item["after"]["access_list"] == ["allow all"]

    sacli(scratch.live.name, "--user", group, "UserPropDelAll")
    assert await every_list(scratch) == before


async def test_a_rule_set_is_created_renamed_and_deleted(scratch) -> None:  # noqa: F811
    holder = ClientHolder(scratch.live.settings)
    api = holder.get()
    before = await scratch.call("list_access_rulesets")
    staff_rules = await scratch.call("list_access_rules", {"ruleset_ids": [1]})
    await scratch.call("create_user", {"users": [{"username": scratch.user}]})
    await scratch.call("create_group", {"name": scratch.group})
    name = f"{scratch.group}-rs"
    made: list[int] = []
    try:
        seen: list[str] = []
        created = await scratch.call(
            "save_access_ruleset",
            {"name": name, "owners": [scratch.user, scratch.group], "all_users": True},
            seen=seen,
        )
        (item,) = created["items"]
        assert item["outcome"] == "done", item
        made.append(item["id"])
        assert sorted(item["after"]["owners"]) == sorted(
            [
                f"{scratch.user} (user) at position 100",
                f"{scratch.group} (group) at position 100",
                "all users at position 100",
            ]
        )
        assert item["after"]["comment"] == ""
        assert NOTE_DOMAIN_RULES in created["notes"]

        renamed = await scratch.call(
            "save_access_ruleset",
            {"name": f"{name}-b", "ruleset_id": item["id"], "comment": "renamed"},
        )
        assert renamed["items"][0]["outcome"] == "done", renamed
        assert renamed["items"][0]["after"]["name"] == f"{name}-b"
        with pytest.raises(ToolError) as error:
            await scratch.call(
                "save_access_ruleset", {"name": f"{name}-b", "ruleset_id": item["id"]}
            )
        assert str(error.value) == MSG_RULESET_NOTHING.format(id=item["id"])
        with pytest.raises(ToolError) as error:
            await scratch.auto("delete_access_rulesets", {"ids": [item["id"]]})
        assert str(error.value) == MSG_AUTO_LIMIT.format(reason=AUTO_ACCESS)

        seen = []
        deleted = await scratch.call(
            "delete_access_rulesets", {"ids": [item["id"]]}, seen=seen
        )
        assert deleted["items"][0]["outcome"] == "done", deleted
        assert deleted["items"][0]["after"] == {"exists": False}
        assert "    also: it has no rules" in seen[0].splitlines()
        assert "all users at position 100" in seen[0]
        made.remove(item["id"])

        # A rule set without an owner is not listed up to 3.2 and is listed from 3.3;
        # it can be deleted on both.
        lost = (await api.post("/access/rulesets/add", {"name": name, "comment": ""}))[
            "id"
        ]
        made.append(lost)
        seen = []
        gone = await scratch.call("delete_access_rulesets", {"ids": [lost]}, seen=seen)
        assert gone["items"][0]["outcome"] == "done", gone
        listed = STAND_VERSIONS[scratch.live.name] >= "3.3"
        label = f"{name} (id {lost})" if listed else f"rule set {lost}"
        assert seen[0].splitlines()[1] == (f"Action: Delete rule set (1 item): {label}")
        why = "" if listed else ", so Access Server does not list it or its name"
        assert f"    also: it has no owner{why}" in seen[0].splitlines()
        assert gone["items"][0]["before"]["owners"] == []
        made.remove(lost)
        with pytest.raises(ToolError) as error:
            await scratch.call("delete_access_rulesets", {"ids": [lost]})
        assert str(error.value) == MSG_NO_SUCH_RULESET.format(id=lost)
    finally:
        if made:
            await api.post("/access/rulesets/delete", {"ids": made})
    assert await scratch.call("list_access_rulesets") == before
    assert await scratch.call("list_access_rules", {"ruleset_ids": [1]}) == staff_rules


@pytest.mark.parametrize("cleanup_works", [True, False])
async def test_a_new_rule_set_deleted_again_has_its_own_audit_line(
    scratch,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    cleanup_works: bool,
) -> None:
    """The server creates the rule set and then refuses its owner, so the tool
    deletes the rule set again. To get there, the owner is sent under a name nobody
    has; for the other case the delete is sent with an id nobody has."""
    api = ClientHolder(scratch.live.settings).get()
    before = await scratch.call("list_access_rulesets")
    await scratch.call("create_user", {"users": [{"username": scratch.user}]})
    name = f"{scratch.user}-rs"
    real = AccessServerClient.post

    async def post(self, path, body=None, **more):
        if path == "/access/user-rulesets/modify":
            body = {"add": {f"{scratch.user}-gone": body["add"][scratch.user]}}
        if path == "/access/rulesets/delete" and not cleanup_works:
            body = {"ids": [999_999_999]}
        return await real(self, path, body, **more)

    left: list[int] = []
    try:
        with monkeypatch.context() as patched:
            patched.setattr(AccessServerClient, "post", post)
            result = await scratch.call(
                "save_access_ruleset", {"name": name, "owners": [scratch.user]}
            )
        (item,) = result["items"]
        if cleanup_works:
            assert item["outcome"] == "failed", item
            said = re.search(r"new rule set (\d+) was deleted again", item["detail"])
            assert said is not None, item
            new = int(said.group(1))
            with pytest.raises(ToolError):
                await api.post("/access/rules/list", {"ruleset_ids": [new]})
        else:
            assert item["outcome"] == "partial", item
            new = item["id"]
            left.append(new)
            assert await api.post("/access/rules/list", {"ruleset_ids": [new]})
        *_, kept, cleanup = scratch.live.audit()
        assert (kept["target"], kept["outcome"]) == (name, item["outcome"])
        assert cleanup["tool"] == "save_access_ruleset"
        assert cleanup["target"] == f"rule set {new}"
        assert cleanup["before"] == {"id": new, "name": name, "comment": ""}
        assert cleanup["batch_id"] is not None
        assert cleanup["batch_id"] == kept["batch_id"]
        if cleanup_works:
            assert cleanup["outcome"] == "applied"
            assert cleanup["after"] == {"exists": False}
            assert cleanup["error"] is None
        else:
            assert cleanup["outcome"] == "failed"
            assert cleanup["after"] is None
            assert "/access/rulesets/delete" in cleanup["error"]
    finally:
        if left:
            await api.post("/access/rulesets/delete", {"ids": left})
    assert await scratch.call("list_access_rulesets") == before


async def approved_after(mcp, tool: str, args: dict, change, *, mode: str = "legacy"):
    """Call `tool`; the admin says yes, but `change` happens on the server while
    the question is open."""

    async def handler(message, response_type, params, context):
        await change()
        fields = params.requested_schema.get("properties", {})
        return ElicitResult(action="accept", content=dict.fromkeys(fields, True))

    async with Client(mcp, mode=mode, elicitation_handler=handler) as client:
        return (await client.call_tool(tool, args)).structured_content


@pytest.mark.parametrize("mode", MODES)
async def test_a_service_changed_behind_the_shown_ones_stops_an_access_list_change(
    scratch,  # noqa: F811
    mode: str,
) -> None:
    """A line of the list shortens a long list of services, so the question cannot
    show a change behind the shown ones; the write must still notice it."""
    api = ClientHolder(scratch.live.settings).get()
    name = scratch.user
    await scratch.call("create_user", {"users": [{"username": name}]})
    ranges = [
        {"protocol": "tcp", "port": 1000 + 10 * n, "end_port": 1009 + 10 * n}
        for n in range(60)
    ]

    async def raw() -> list[dict]:
        body = {"users": [name], "filters": {"object_type": "user"}}
        listed = await api.post("/userprop/access/list", body)
        return [p for p in listed["profiles"] if p.get("username") == name]

    try:
        made = await scratch.call(
            "modify_access_list",
            {"owner": name, "add": [{**NETWORK, "services": ranges}]},
        )
        assert made["items"][0]["outcome"] == "done", made
        (label,) = made["items"][0]["after"]["access_list"]
        assert " more (nat)" in label
        (entry,) = await raw()

        async def another_admin_changes_the_last_service() -> None:
            services = entry["access_route"]["subnet"]["service"]
            last = {**services[-1], "start_port": 9990, "end_port": 9999}
            subnet = {
                **entry["access_route"]["subnet"],
                "service": [*services[:-1], last],
            }
            changed = {
                **entry,
                "access_route": {**entry["access_route"], "subnet": subnet},
            }
            await api.post(
                "/userprop/access/set",
                {"items_remove": [entry], "items_append": [changed]},
            )

        with pytest.raises(ToolError) as error:
            await approved_after(
                scratch.live.mcp,
                "modify_access_list",
                {"owner": name, "add": [{"subnet": "192.168.250.0/24", "allow": True}]},
                another_admin_changes_the_last_service,
                mode=mode,
            )
        assert str(error.value) == MSG_CHANGED
        (now,) = await raw()
        assert now["access_route"]["subnet"]["service"][-1]["start_port"] == 9990
        (shown,) = await labels(scratch, name, "user")
        assert shown == "allow nat 10.77.0.0/24"
    finally:
        left = await raw()
        if left:
            await api.post("/userprop/access/set", {"items_remove": left})


async def test_a_rule_set_is_given_moved_and_taken_away(scratch) -> None:  # noqa: F811
    api = ClientHolder(scratch.live.settings).get()
    before = await scratch.call("list_access_rulesets")
    await scratch.call("create_user", {"users": [{"username": scratch.user}]})
    await scratch.call("create_group", {"name": scratch.group})
    made: list[int] = []
    try:
        created = await scratch.call(
            "save_access_ruleset",
            {"name": f"{scratch.group}-rs", "owners": [scratch.group]},
        )
        ruleset = created["items"][0]["id"]
        made.append(ruleset)

        seen: list[str] = []
        given = await scratch.call(
            "assign_access_ruleset",
            {"ruleset_id": ruleset, "owners": [scratch.user], "all_users": True},
            seen=seen,
        )
        assert [i["outcome"] for i in given["items"]] == ["done", "done"], given
        assert [i["target"] for i in given["items"]] == [scratch.user, "all users"]
        assert all(i["after"]["position"] == 100 for i in given["items"])
        assert (
            seen[0]
            .splitlines()[1]
            .startswith(
                f"Action: Assign rule set {scratch.group}-rs (id {ruleset}) (2 items):"
            )
        )

        moved = await scratch.call(
            "assign_access_ruleset",
            {"ruleset_id": ruleset, "owners": [scratch.user], "position": 50},
        )
        assert moved["items"][0]["before"]["position"] == 100
        assert moved["items"][0]["after"]["position"] == 50
        with pytest.raises(ToolError) as error:
            await scratch.call(
                "assign_access_ruleset",
                {"ruleset_id": ruleset, "owners": [scratch.user]},
            )
        assert "already has rule set" in str(error.value)

        taken = await scratch.call(
            "assign_access_ruleset",
            {"ruleset_id": ruleset, "all_users": True, "unassign": True},
        )
        assert taken["items"][0]["outcome"] == "done", taken
        assert taken["items"][0]["after"]["position"] is None
        assert taken["items"][0]["after"]["owners_that_keep_it"] == sorted(
            [f"{scratch.user} (user)", f"{scratch.group} (group)"]
        )
        with pytest.raises(ToolError) as error:
            await scratch.call(
                "assign_access_ruleset",
                {
                    "ruleset_id": ruleset,
                    "owners": [scratch.user, scratch.group],
                    "unassign": True,
                },
            )
        assert str(error.value) == MSG_LAST_OWNER.format(id=ruleset)
        with pytest.raises(ToolError) as error:
            await scratch.auto(
                "assign_access_ruleset",
                {"ruleset_id": ruleset, "all_users": True},
            )
        assert str(error.value) == MSG_AUTO_LIMIT.format(reason=AUTO_ACCESS)
        rows = (await scratch.call("list_access_rulesets"))["rulesets"]
        assert sorted(
            (row["owner"], row["position"]) for row in rows if row["id"] == ruleset
        ) == sorted([(scratch.user, 50), (scratch.group, 100)])

        # The other owner goes while the question is open: nothing is written.
        of_group = {scratch.group: {"ruleset_ids": [ruleset]}}

        async def the_group_loses_it() -> None:
            await api.post("/access/user-rulesets/modify", {"delete": of_group})

        with pytest.raises(ToolError) as error:
            await approved_after(
                scratch.live.mcp,
                "assign_access_ruleset",
                {"ruleset_id": ruleset, "owners": [scratch.user], "unassign": True},
                the_group_loses_it,
            )
        assert str(error.value) == MSG_CHANGED
        rows = (await scratch.call("list_access_rulesets"))["rulesets"]
        assert [row["owner"] for row in rows if row["id"] == ruleset] == [scratch.user]
        await api.post(
            "/access/user-rulesets/modify",
            {"add": {scratch.group: [{"ruleset_id": ruleset, "position": 100}]}},
        )

        # A comment written while the question is open is not overwritten.
        added = await scratch.call(
            "modify_access_rules",
            {"ruleset_id": ruleset, "add": [{"domain": NAME_T1, "action": "nat"}]},
        )
        (rule_id,) = added["items"][0]["added"]

        async def rules() -> list[dict]:
            listed = await api.post("/access/rules/list", {"ruleset_ids": [ruleset]})
            return listed["rules"]

        async def someone_writes_a_comment() -> None:
            (rule,) = await rules()
            changed = {**rule, "comment": "from another admin"}
            await api.post("/access/rules/modify", {"add": [changed]})

        with pytest.raises(ToolError) as error:
            await approved_after(
                scratch.live.mcp,
                "modify_access_rules",
                {"ruleset_id": ruleset, "update": [{"id": rule_id, "action": "deny"}]},
                someone_writes_a_comment,
            )
        assert str(error.value) == MSG_CHANGED
        (rule,) = await rules()
        assert (rule["action"], rule["comment"]) == ("nat", "from another admin")

        # A rule set without an owner can be given one.
        lost = (
            await api.post(
                "/access/rulesets/add", {"name": f"{scratch.group}-lost", "comment": ""}
            )
        )["id"]
        made.append(lost)
        found = await scratch.call(
            "assign_access_ruleset", {"ruleset_id": lost, "owners": [scratch.group]}
        )
        assert found["items"][0]["outcome"] == "done", found
        assert found["items"][0]["after"]["position"] == 200
    finally:
        if made:
            await api.post("/access/rulesets/delete", {"ids": made})
    assert await scratch.call("list_access_rulesets") == before


async def test_domain_rules_open_a_name_and_refuse_it(scratch) -> None:  # noqa: F811
    require_client_image()
    api = ClientHolder(scratch.live.settings).get()
    before = await scratch.call("list_access_rulesets")
    name = scratch.user
    await scratch.call("create_user", {"users": [{"username": name}]})
    await scratch.call("update_user", {"usernames": [name], "autologin": True})
    profile = await scratch.autologin_profile(name)
    made: list[int] = []
    try:
        created = await scratch.call(
            "save_access_ruleset", {"name": f"{name}-rs", "owners": [name]}
        )
        ruleset = created["items"][0]["id"]
        made.append(ruleset)

        opened = await scratch.call(
            "modify_access_rules",
            {
                "ruleset_id": ruleset,
                "add": [
                    {
                        "domain": "T1.McpProbe.Test.",
                        "action": "nat",
                        "match_type": "domain",
                    }
                ],
            },
        )
        (item,) = opened["items"]
        assert item["outcome"] == "done", item
        (t1_rule,) = item["added"]
        assert item["after"]["rules"] == [
            f"nat {NAME_T1} (position 100, rule {t1_rule})"
        ]

        client = await scratch.connect(name, profile)
        probe = Probe(client.name)
        answer = probe.lookup(NAME_T1)
        assert isinstance(answer, list) and answer[0].startswith("100.64."), answer
        assert probe.ping(answer[0])
        assert probe.http(answer[0], 8080)
        assert not probe.ping(T1)
        assert probe.lookup(NAME_T2) == [T2]

        seen: list[str] = []
        changed = await scratch.call(
            "modify_access_rules",
            {
                "ruleset_id": ruleset,
                "update": [{"id": t1_rule, "action": "deny"}],
                "add": [{"domain": NAME_T2, "action": "nat", "match_type": "domain"}],
            },
            seen=seen,
        )
        (item,) = changed["items"]
        assert item["outcome"] == "done", item
        assert item["added"][0] == t1_rule
        assert f"    also: changes rule {t1_rule}: action nat -> deny" in (
            seen[0].splitlines()
        )
        assert NOTE_DOMAIN_DENY in changed["notes"][0]

        client.stop()
        client = await scratch.connect(name, profile)
        probe = Probe(client.name)
        refused = probe.lookup(NAME_T1)
        if STAND_VERSIONS[scratch.live.name] >= "3.2":
            assert "REFUSED" in str(refused), refused
        else:
            assert refused == [T1], refused
        assert not probe.ping(T1)
        answer = probe.lookup(NAME_T2)
        assert isinstance(answer, list) and answer[0].startswith("100.64."), answer
        assert probe.ping(answer[0])

        with pytest.raises(ToolError) as error:
            await scratch.auto(
                "modify_access_rules", {"ruleset_id": ruleset, "delete": [t1_rule]}
            )
        assert str(error.value) == MSG_AUTO_LIMIT.format(reason=AUTO_ACCESS)
        with pytest.raises(ToolError) as error:
            await scratch.call(
                "modify_access_rules", {"ruleset_id": ruleset, "delete": [999999]}
            )
        assert str(error.value) == (
            f"Action blocked: Rule set `{ruleset}` does not contain a rule with ID "
            "`999999`."
        )
        cleared = await scratch.call(
            "modify_access_rules",
            {"ruleset_id": ruleset, "delete": [t1_rule, item["added"][1]]},
        )
        assert cleared["items"][0]["outcome"] == "done", cleared
        assert cleared["items"][0]["after"] == {"rules": []}
    finally:
        if made:
            await api.post("/access/rulesets/delete", {"ids": made})
    assert await scratch.call("list_access_rulesets") == before
