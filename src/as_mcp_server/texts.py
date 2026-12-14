"""Fixed texts of write mode. Agents relay them word for word, so they are frozen."""

from __future__ import annotations

MSG_CANCELLED = "Cancelled by the admin; nothing was changed."
MSG_NO_ELICITATION = (
    "Your AI app cannot show an approval prompt, so as-mcp-server did not make this "
    "change. Use an app that supports MCP elicitation, or set "
    "OPENVPN_AS_APPROVAL=auto in the MCP server settings to make changes without "
    "being asked."
)
MSG_NO_ELICITATION_NEEDS_PERSON = (
    "Your AI app cannot display an approval prompt, so `as-mcp-server` did not apply "
    "this change. Setting `OPENVPN_AS_APPROVAL=auto` does not bypass this requirement, "
    "because {reason}. To apply the change, use an app that supports approval prompts "
    "or update the settings directly in the OpenVPN Access Server Admin UI."
)
MSG_CHANGED = "Changed on the server since the preview; nothing was written."
MSG_WRITE_BUSY = (
    "Action blocked: Another `as-mcp-server` process on this machine is currently "
    "modifying this OpenVPN Access Server instance and did not complete within "
    "{seconds:g} seconds. No changes were made. Wait a moment, then run `{tool}` "
    "again."
)
MSG_LATE_ANSWER = (
    "Action blocked: The confirmation response for `{tool}` arrived more than 10 "
    "minutes after the prompt, or does not match the request. No changes were made. "
    "Call `{tool}` again to initiate a new confirmation prompt."
)
MSG_LOCKOUT = (
    "Action blocked: This change would lock `as-mcp-server` out of its own "
    "administrator account (`{name}`). Apply this change in the Admin Web UI if "
    "intended."
)
MSG_AUTO_LIMIT = (
    "Action blocked in automatic approval mode: {reason}. Retry the operation in an "
    "application that supports confirmation prompts, or configure it in the Admin "
    "Web UI."
)
MSG_RESTART_NEEDS_PROMPT = (
    "Action blocked: A warm restart always requires administrator confirmation, and "
    "your AI application does not support confirmation prompts. The server was not "
    "restarted. Use an application that supports Model Context Protocol (MCP) "
    "elicitation."
)
NOTE_RESTARTED = (
    "Access Server was restarted (warm). Connected VPN clients may have been "
    "disconnected and reconnect by themselves. Groups created before the restart "
    "work now."
)
NOTE_RESTARTED_NODES = (
    "The cluster nodes that answered were restarted (warm). Connected VPN clients "
    "may have been disconnected and reconnect by themselves. Groups created before "
    "the restart work now on these nodes."
)
NOTE_NODE_NOT_RESTARTED = (
    "Cluster node {node} did not answer and was not restarted: changes that wait "
    "for a restart do not apply on it yet. Call warm_restart again when the node "
    "is back."
)
MSG_NO_NODE_ANSWERS = (
    "Action blocked: No cluster node responded, so the server was not restarted. "
    "Check `get_server_status` and try again."
)
WARN_FRESH_GROUP = (
    "group {group} was created after the last restart: {name} cannot connect "
    "until a warm restart (warm_restart)"
)
MSG_AUTO_FRESH_GROUP = (
    "Action blocked in automatic approval mode: Group `{group}` was created after "
    "the last server restart, which would prevent `{name}` from connecting. Run "
    "`warm_restart` first, then retry the operation."
)
# Measured on 3.2.4 and 3.1.0: removed, moved or added, such a user gets an address
# from the pool it had until a warm restart; an access list of the group alone does not.
WARN_ACCESS_LIST_POOL = (
    "Note: Because `{name}` has a dedicated access control rule, OpenVPN Access "
    "Server will continue assigning them a VPN IP address from their current "
    "address pool until you perform a warm restart. To apply this change, run "
    "`warm_restart`."
)
WARN_RECONNECT = (
    "{name} is connected and keeps the old access until the session ends; "
    "disconnect_vpn_sessions ends it"
)
NOTE_GROUP_MOVE = (
    "A user moved to another group gets the values of that group at the next VPN "
    "connection; a running session keeps the old ones until it ends. The members "
    "of a group created since the last restart cannot connect until warm_restart."
)
WARN_OWN_MFA = (
    "the account as-mcp-server signs in with ({name}) will need an MFA code at the "
    "next sign-in."
)
MSG_UNTESTED = "Access Server {server} is not on the tested list of as-mcp-server {mcp}"
MSG_USE_BLOCK = (
    "Action blocked: Use `block_user` to block a user; this also disconnects the "
    "user's active sessions."
)
MSG_NOT_DISCONNECTED = (
    "{name} is blocked but is not disconnected by this change; use "
    "disconnect_vpn_sessions."
)
# After "Call disconnect_vpn_sessions ...": that tool refuses a user without a session.
NOTE_NO_SESSION = (
    "If the response indicates that a user has no active VPN session, that user "
    "is already disconnected."
)
MSG_ONE_TARGET = "Give exactly one of {a} or {b}."
# Confirmed by the Access Server team: the global subnet rules are configuration keys.
NOTE_GLOBAL_IP = (
    "Global IP/subnet rules are server settings, not access lists: read "
    "vpn.server.routing.private_network.0, .1, ..., "
    "vpn.server.routing.routed_subnets.0, .1, ... and "
    "vpn.server.routing.private_access with get_status_overview."
)
# Measured on 3.1.0 and 3.2.4: an IPv6 access list set on the server is not in the
# answer of /userprop/access/list, and the API refuses to write one.
NOTE_IPV6_ACCESS = "IPv6 access lists are not returned by the API."
NOTE_ACCESS_LISTS = f"{NOTE_GLOBAL_IP} {NOTE_IPV6_ACCESS}"
CLIENT_REASON = "Disconnected by your administrator."
DEFAULT_REASON = "Disconnected through as-mcp-server"
MSG_USE_BLOCK_GROUP = (
    "Action blocked: Use `block_group` to block a group, which also disconnects "
    "its members' active sessions."
)
MSG_BLOCK_OWN_GROUP = (
    "Action blocked: OpenVPN Access Server does not allow an administrator to block "
    "the group assigned to their own account, and `as-mcp-server` signs in as "
    "`{name}`, who is a member of `{group}`. No changes were made. To block "
    "`{group}`, sign in as an administrator outside that group, for example, through "
    "the OpenVPN Access Server Admin UI."
)
AUTO_ACCESS = (
    "access control rules are updated only after you confirm the approval prompt"
)
AUTO_PASSWORD = "a password is reset only after you confirm the approval prompt"
AUTO_MFA = (
    "multi-factor authentication (MFA) is reset only after you confirm the "
    "approval prompt"
)
AUTO_DELETE = (
    "users, groups and connection profiles are deleted only after you confirm the "
    "approval prompt"
)
MSG_UNTESTED_REFUSED = (
    "Action blocked: OpenVPN Access Server `{server}` is not on the supported "
    "version list for `as-mcp-server` `{mcp}`, and access control rules can be "
    "modified only on tested versions. To apply this change, update the "
    "settings in the OpenVPN Access Server Admin UI."
)
NOTE_ACCESS_LIST_RESTART = (
    "Changes saved. OpenVPN Access Server applies an updated access control rule only "
    "after you perform a warm restart, which may briefly reconnect some users. "
    "Until then, the previous access control rule remains active. Confirm with the VPN "
    "administrator before running `warm_restart`."
)
NOTE_DOMAIN_RULES = (
    "Changes saved. Domain rules take effect without requiring a restart, "
    "starting on the user's next VPN connection. They apply to domain names "
    "that the device resolves through the VPN's DNS; the host's IP address "
    "itself is not routed."
)
NOTE_DOMAIN_DENY = (
    "A domain rule with the `deny` action applies to the domain name only; it "
    "does not block the host's IP address, and an access control rule that "
    "permits that address still allows the traffic through. To block a specific "
    "IP address, update the access control rule."
)
MSG_LAST_OWNER = (
    "Action blocked: Rule set `{id}` would have no remaining owners, and "
    "OpenVPN Access Server does not list unassigned rule sets. To remove the "
    "rule set, use `delete_access_rulesets`."
)
MSG_NO_SUCH_RULESET = "Action blocked: No rule set exists with ID `{id}`."
NOTE_NOT_IN_ADMIN_UI = (
    "The OpenVPN Access Server Admin UI does not display this entry, but you can view "
    "it using the `sacli` command-line tool."
)
MSG_DUPLICATE_ENTRY = (
    "Action blocked: The access control rule for `{owner}` already includes `{entry}`."
)
MSG_CONFLICT_ENTRY = (
    "Action blocked: The access control rule of {owner} already has {entry} with the "
    "opposite action. Remove it in the same call if the new entry should "
    "replace it."
)
MSG_NOT_WRITABLE = (
    "Action blocked: The access control rule for `{owner}` contains `{entry}`, which "
    "the Web API cannot rewrite, and applying this change requires rewriting "
    "that entry. To apply this change, update the settings in the OpenVPN "
    "Access Server Admin UI."
)
MSG_NO_SUCH_ENTRY = (
    "Action blocked: The access control rule for `{owner}` does not include `{entry}`."
)
WARN_HIDDEN = (
    "`{entry}` has no effect because `{earlier}` is evaluated first and matches "
    "the same traffic."
)
WARN_RULE_HIDDEN = (
    "This rule will have no effect: `{rule}` ({where}). Because the rule "
    "`{earlier}` ({earlier_where}) is evaluated first and matches all domain "
    "names, OpenVPN Access Server never reaches the `{action}` rule. To apply the "
    "`{action}` rule, place it before position {position}."
)
MSG_NO_ACCESS_CHANGE = (
    "Action blocked: No changes were specified. Provide at least one entry to "
    "add or remove."
)
MSG_GROUP_AND_REMOVE = (
    "Action blocked: Specify either `group` or `remove_from_all_groups`, not both."
)
MSG_IN_NO_GROUP = "Action blocked: `{name}` is not assigned to any group."
MSG_NODE_NEEDED = (
    "Action blocked: This OpenVPN Access Server deployment is a cluster, so "
    "identifying a session requires specifying its node. Copy `daemon_id`, "
    "`client_id`, and `node` from `get_active_vpn_connections`."
)
MSG_NO_SUCH_NODE = (
    "Action blocked: `{node}` is not a node in this cluster. Copy the node "
    "identifier from `get_active_vpn_connections`; a standalone server does not "
    "have cluster nodes."
)
MSG_NODE_DOWN = (
    "Cluster node {node} did not answer, so a VPN session on it may still be "
    "connected. Repeat the call when the node is back, or disconnect the session "
    "on that node."
)
MSG_NO_MFA_TO_RESET = (
    "Action blocked: `{name}` has not configured multi-factor authentication "
    "(MFA), so there is nothing to reset."
)
MSG_MFA_NOT_ALLOWED = (
    "Action blocked: `{name}` signs in using `{method}`, which does not use "
    "OpenVPN Access Server multi-factor authentication (MFA), so there is "
    "nothing to reset."
)
# Measured on 3.1.0 and 3.2.4 (dev/README.md).
NOTE_PASSWORD_RESET = (
    "The previous password stops working immediately; however, the user's "
    "active VPN session remains connected."
)
NOTE_MFA_RESET = (
    "The user must configure multi-factor authentication (MFA) again on their "
    "next sign-in."
)
# Read mode only: an admin who asks for a change learns how to get the write tools.
READ_ONLY_HINT = (
    "This server runs in read-only mode; the tools that modify OpenVPN Access Server "
    "are disabled. When an administrator requests a configuration change, inform "
    "them that write mode can be enabled by setting `OPENVPN_AS_WRITE_TOOLS=true` in "
    "the Model Context Protocol (MCP) configuration for this application and then "
    "restarting it. Do not attempt to apply the change through an alternative "
    "method.\n"
)
# The notice after a version change (notice.py); placeholders filled in code.
NOTICE_FIRST_RUN = (
    "Notice from `as-mcp-server`: Version `{new}` is running on this host for the "
    "first time."
)
NOTICE_UPDATED = (
    "Notice from `as-mcp-server`: Updated from version `{old}` to version `{new}`."
)
NOTICE_DOWNGRADE = (
    "Notice from `as-mcp-server`: Version `{new}` is running; this host previously "
    "ran the newer version `{old}`."
)
NOTICE_WHAT_IS_NEW = "What's new in version `{new}`:"
NOTICE_DETAILS = (
    "Details: https://github.com/OpenVPN/as-mcp-server/blob/main/CHANGELOG.md"
)
NOTICE_TELL_ONCE = "Inform the administrator about this once."
NOTICE_HIGHLIGHTS: dict[str, tuple[str, ...]] = {
    "0.3.1": (
        ("Added support for OpenVPN Access Server 3.3.0 in both read and write modes."),
        (
            "The text returned by the MCP server to the AI agent is better formatted "
            "and easier to read."
        ),
        "When write mode is disabled, the agent now explains how to enable it.",
    ),
}
