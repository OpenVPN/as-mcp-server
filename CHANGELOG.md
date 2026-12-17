# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.1] - Unreleased

Access Server 3.3.0 support, a notice after an upgrade, and one wording for refused actions.

### Added
- Access Server 3.3.0 is tested: all tools verified, read and write. OpenVPN Access Server
  3.3.0 introduces policy sets (location, time, and device conditions for a connection).
  `as-mcp-server` 0.3.1 does not include tools for managing policy sets; configure them in the
  Admin UI or using `sacli`.
- A notice after the version changed. as-mcp-server keeps the last version it announced in
  `state.json` in the configuration directory (readable by its owner only; nothing in it
  leaves the machine). After an install, upgrade or downgrade the first successful tool
  result carries a one-time notice from as-mcp-server with what is new and a link to the
  changelog. Deleting the file only makes the notice appear again.
- With write mode off, the instructions the server gives the agent say that changes need
  `OPENVPN_AS_WRITE_TOOLS=true` in the MCP configuration and a restart of the app.

### Changed
- Every refused action starts with `Action blocked:` (before, some started with `Refused:`);
  in automatic approval mode with `Action blocked in automatic approval mode:`.
- The refusal texts are reworded: names and values stand in backticks, and the texts say
  "OpenVPN Access Server" in full.
- The refusal texts about an access list say "access control rule". The approval question,
  the tool descriptions and the README still say "access list".
- On 3.3.0 Access Server redacts the two `acme.internal` private keys of the support report
  itself; as-mcp-server still redacts them for older versions.

### Fixed
- A rule set without an owner is shown correctly on Access Server 3.3.0, which lists it (older
  versions do not). Before, the delete question showed "None (user) at position None". A new
  rule set still needs an owner, and a rule set is still not taken from its last owner.
- README said that `uvx` keeps using the version it first cached. Measured with uv 0.11.15:
  the next start after a new release runs the new release. The text now says so.

### Development
- The dev stand has three servers: `as-latest` is 3.3.0 (built from the packages by
  `dev/as-3-3-0/Dockerfile`), `as-3-2-4` is 3.2.4 (port 947) with the start script of the 3.2.3
  image, because a fresh server from the unchanged 3.2.4 image loses its two VPN connections
  within two minutes, and `as-3-1-0` is 3.1.0. The cluster nodes run 3.3.0 and wait for their
  database. Live tests run on all three by default; `OPENVPN_AS_LIVE_STANDS` picks a subset.

## [0.3.0] - 2026-12-10

The first release with write mode: an administrator can let the agent change users, groups,
connection profiles, sessions, access lists and domain rules. It is off by default. A change
is shown for approval before it is written; automatic approval, a separate setting with hard
limits, writes without the question. No 0.2.0 was published; this section lists everything
that changed since 0.1.0.

### Added

Write mode and approval:
- Setting `OPENVPN_AS_WRITE_TOOLS` (default `false`): `true` registers twenty-one more tools.
  `OPENVPN_AS_APPROVAL` (`prompt` or `auto`) and `OPENVPN_AS_OUTPUT_DIR`. The first two are
  shown by `connection_info` and `as-mcp-server check`.
- The approval question: before a change is written the server shows the server, the action,
  every target with `before -> after` and the side effects, and asks through MCP elicitation.
  Its first three lines carry the server, the action with the count and the first names, and
  the totals or the change itself (`Total: admin false -> true`), because some apps show no
  more than that. For several items it says "K of N items need attention" right under the
  action line, followed by the warnings. A line under an item holds up to 1200 characters,
  and a list in it ends with "and N more" when it does not fit. The yes/no field has the
  default "no".
- The answer is bound to the call and to the state that was shown. The state is read again
  right before the write; if it changed while the question was open, nothing is written
  ("Changed on the server since the preview; nothing was written."). The state includes the
  values a user or a group inherits from the server, the members of a group in
  `update_group` (shown as `members` in `before` and `after`), the members of a group that
  set `deny=false` themselves in `block_group` (`members_with_own_deny_false`), every entry
  of an access list in full (`access_list_digest`), and the account the server signs in
  with: its group and its nine values, each with where it comes from.
- An app that cannot show the approval question gets a fixed message and nothing changes.
  For a change that automatic mode refuses too, the message says that automatic mode does
  not help, gives the reason, and points to an app that asks or to the Admin UI. An answer
  that comes more than 10 minutes after the question changes nothing and says what to do.
- Automatic approval (`OPENVPN_AS_APPROVAL=auto`) with hard limits: nobody becomes an
  administrator, MFA is not switched off, no authentication method is changed, no user is
  created with a method other than the one it would inherit, autologin is not switched on,
  no autologin profile or link is created, MFA is not switched on for the account the server
  signs in with. It refuses every delete of a user, a group or connection profiles
  (`delete_user`, `delete_group`, `delete_connection_profiles`), because a delete cannot be
  taken back; blocking stays possible. It refuses the access tools and the two resets.
- The account the server signs in with cannot be deleted, blocked, demoted, moved to another
  group, taken out of its group, switched to another authentication method or given a
  password or MFA reset, also not through its group. It is recognised without looking at
  letter case. Switching MFA on for it brings a warning that the next sign-in will need an
  MFA code.
- List calls: up to 100 items with one approval, every item checked before anything is
  written, a result per item, nothing repeated after a timeout. A list is refused as a whole
  when one of its items changed while the question was open; items written before a failure
  are not rolled back.
- Writes take turns: the as-mcp-server processes of one computer that share the config dir
  write to the same Access Server one after another (a file lock, freed when a process
  ends). A process that waits longer than 60 seconds writes nothing and says so.
- An audit log, `<config dir>/audit.jsonl`: one line per item for every change the server
  tried, refused or saw cancelled. A call whose arguments are invalid by themselves (for
  example more than 100 items) leaves no line. The line of an approval answer that came too
  late, or belongs to no question, names the tool and holds no arguments.
- Files in the output folder are readable by their owner only. The part of a file name that
  comes from a user name keeps letters, digits, `.`, `_` and `-`, and is cut at 160 bytes. A
  relative `OPENVPN_AS_OUTPUT_DIR` is made a full path from the working directory of the
  server process, and the tools return full paths.

Users, groups and sessions:
- Users: `create_user` (a list; an optional generated password goes to a file, a password is
  never a parameter), `update_user` (one change for a list of users, a move to another
  group, `reset_to_inherited`, `remove_from_all_groups=true`; `deny=true` is refused in
  favour of `block_user`) and `delete_user` (profiles, the user, then the user's running
  sessions, which Access Server would leave connected).
- Groups: `create_group`, `update_group` and `delete_group`. Access Server refuses the VPN
  connections of the members of a new group until it is restarted; `create_group` says so
  before and after the change. `update_group(deny=true)` is refused in favour of
  `block_group`.
- `block_user` sets `deny` and then disconnects the user's running sessions, because Access
  Server does not end a running session when a user is blocked; it reports a session that
  is still connected. `deny` alone refuses both new VPN connections and the sign-in to the
  web interface; `deny_web` is left as it is (measured on 3.1.0 and 3.2.4).
- `block_group`: `deny` on a group, then the running sessions of the members it blocks are
  disconnected; a member with its own `deny=false` stays connected and is named. The group
  of the account the server signs in with is refused before the question.
- `disconnect_vpn_sessions` takes usernames or single sessions and does not block. The text
  shown to the VPN user is fixed.
- `reset_user_password`: a new generated password per local user, saved to a file; the old
  one stops working at once, a running VPN session stays connected.
- `reset_user_mfa`: the user sets up MFA again at the next sign-in; the new secret that
  Access Server returns is dropped. A name without a user record is refused before the
  request, because Access Server would create a record for it.
- A change that blocks a user without disconnecting them (a move into a blocked group, a
  reset of `deny`) names the connected users in the approval text and in `warnings`.
- `update_user` that moves a connected user to another group says that the running session
  keeps the old access until it ends; a restart does not move a running session to the new
  group (measured on 3.1.0 and 3.2.4). It warns when a user with an access list of its own
  changes group: Access Server keeps giving the user an address from the pool it had until a
  warm restart, also at new connections.

Connection profiles:
- `create_connection_profile`, `create_profile_download_link` and
  `delete_connection_profiles`. A profile or a link is saved to a file in the output folder
  and the tool returns the path, never the content. The file name carries the kind of
  profile, in the words of the Admin UI (`profile-userlocked-` or `profile-autologin-`). A
  download link is what Access Server calls a Token URL. A name that is not an existing user
  is refused (Access Server itself would issue a profile to a group name or an unknown
  name). Download links are limited to 7 days and 5 uses (`autologin`: 24 hours and 5 uses).

Access lists and domain rules:
- `modify_access_list`: add or remove IPv4 access-list entries (class `route` or `nat`) of one
  user or group in one request. Access Server applies the first entry that matches, so a
  narrower entry goes in front of a wider one; the approval question shows the order after
  the change, and the order is read back. A changed access list applies after a warm restart,
  and the result says so. Refused on an untested Access Server minor, in automatic mode, for
  `__DEFAULT__`, for a duplicate entry or an opposite one for the same traffic, and when an
  entry of class `all` would have to be rewritten.
- Domain rules: `save_access_ruleset` (a new rule set with its owners in one approval, or a
  new name and comment), `assign_access_ruleset` (give, move to another position, take away;
  never from the last owner), `modify_access_rules` (add, change by id, delete, in one request;
  match types `domain`, `subdomain` and `domain_or_subdomain`) and `delete_access_rulesets`. A
  rule with `deny` carries the note that it does not block the address of the host. The domain
  `*` (or `*.`) means every name, written as the Admin UI writes `*.`; a rule behind it in the
  same rule set is named as one that has no effect. `save_access_ruleset` deletes a new rule
  set again when it cannot give it to its owners; this delete has its own audit line.
- A change that writes what the Admin UI does not show (a deny entry of an access list, a
  domain rule of type `subdomain` or with the action `deny` or `bypass`) says so in the
  approval question and the result, and that `sacli` shows it.

Restart, clusters and reports:
- `warm_restart`: a warm restart of Access Server. No other tool restarts the server. It
  asks for approval in every mode, also with `OPENVPN_AS_APPROVAL=auto`, and the question
  says how many VPN clients are connected. Three changes wait for a warm restart: a new
  group, a changed access list, and the address pool of a user with an access list of its
  own whose group changed. Domain rules do not wait for one.
- The server remembers the groups it created since the last restart
  (`<config dir>/fresh_groups.json`, kept between sessions, cleared by a restart made
  anywhere). `create_user` and `update_user` that put a user into such a group say that the
  user cannot connect until a warm restart; in automatic approval mode they are refused. A
  group created in the Admin UI is not known and gets no warning. A group deleted with
  `delete_group` and created again under the same name before any restart is not treated
  as new: Access Server still accepts its members (measured on 3.1.0 and 3.2.4), and keeps
  the access rules of the deleted group until a warm restart; `create_group` says so.
- Clusters: a node lists and disconnects only its own VPN clients, so the server asks every
  node through the one it is signed in to. `get_active_vpn_connections` returns the clients
  of every node, each with `node`, and names a node that did not answer in
  `nodes_not_answering`. `block_user`, `block_group`, `delete_user` and
  `disconnect_vpn_sessions` end the sessions on every node; when a node does not answer the
  result is partial and names it. A single session in `disconnect_vpn_sessions` takes
  `node`, required in a cluster. `warm_restart` restarts every node, one item per node, and
  names a node that does not answer. A user whose session may be on a silent node is not
  called disconnected: `disconnect_vpn_sessions` refuses and names the node. A server that
  is in no cluster behaves as in 0.1.0.
- `create_support_report`, registered only in write mode: saves the Access Server support
  report to a file and returns the path and the size, never the text. It changes nothing on
  the server and asks no approval; the request may take up to 5 minutes. It writes one audit
  line per report. Access Server up to 3.2.4 leaves two private keys in the report in clear
  (`acme.internal.private_key` and `acme.internal.cert_private_key`, on a server with a
  Let's Encrypt certificate): the value of a setting whose name says private key, and every
  PEM block of a private key, is replaced with `[redacted by as-mcp-server]` before the file
  is written.

Read tools, always on:
- `list_connection_profiles` (who holds which connection profile; never the profile file or
  its key; serials are strings of digits) and `list_access_lists` (IPv4 access lists of
  users and groups, with a note that the global IP/subnet rules are server settings read
  with `get_status_overview`, and that IPv6 access lists are not returned by the API).
- A 404 that names a missing object quotes Access Server instead of pointing at the server
  version.
- `docs/testing.md`: the manual checklist for the approval question in real apps.

### Changed
- The thirteen tools of 0.1.0 are unchanged, in both modes, except three:
  `get_active_vpn_connections` in a cluster returns the clients of every node (see above);
  the description of `get_server_info` says that its hostname is the machine's name and that
  the address VPN clients connect to is the configuration key `host.name`; the description
  of `list_users` says that access lists are not part of its answer and names
  `list_access_lists`.
- The server instructions for "what can user X reach" send the agent to
  `get_status_overview` for the global IP/subnet rules (the configuration keys
  `vpn.server.routing.private_network.<N>`, `vpn.server.routing.routed_subnets.<N>` and
  `vpn.server.routing.private_access`) instead of to the Admin UI.
- The server instructions and README said that five failed logins lock an account. Measured
  on 3.1.0 and 3.2.4: the sixth one does. The instructions now say "more than five".
- `as-mcp-server --help` and the package description no longer call the server read-only:
  it is read-only until `OPENVPN_AS_WRITE_TOOLS=true`.
- `requires-python` is `>=3.12,<3.15`: some dependencies have no Windows build for Python
  3.15, and an install there failed.
- An Access Server version that cannot be read is treated as below the supported minimum.
- FastMCP 4.1 or newer is required.
- Tested on Access Server 3.1.0 and 3.2.4.
- README, as tested for this release: `opencode mcp add` writes `opencode.json` in the
  current folder, not the file in `~/.config/opencode`, and OpenCode 1.x is set up by hand,
  because with OpenCode 1.19.6 the command wrote a file that OpenCode refuses, and it does
  not show the approval question; a warning not to put the password into that file; Claude
  Desktop 18.19841.1 stops waiting for a tool after about 140 seconds and a slow support
  report is then not saved; VS Code 1.149.0 shows the approval question as Markdown, so a
  name can look different from the stored one (also in SECURITY.md); uv may run the server
  on Python 3.15 although it is not supported.
- README no longer promises the per-request `DEBUG` lines in the MCP log file of Claude
  Code: that file keeps only what the server wrote while it started.

### Fixed
- An invalid `OPENVPN_AS_*` variable (for example `OPENVPN_AS_LOG_LEVEL=loud`) is reported
  as one line that names the variable and the allowed values, with exit code 1, instead of a
  Python traceback.
- `OPENVPN_AS_LOG_LEVEL` now sets the level of as-mcp-server's own lines only. Libraries
  log from WARNING up, so `DEBUG` no longer prints the HTTP library's lines with response
  headers, and `INFO` no longer prints full request URLs.
- `as-mcp-server setup` and `check` without a terminal (for example `setup --url ... --username
  ... </dev/null`) ended in a Python traceback when they had to ask for something. They now
  print one line that names the missing answer and exit with code 1. A password piped into
  `setup` is read without a warning.
- A `~` at the start of `OPENVPN_AS_CONFIG_DIR` or `OPENVPN_AS_CA_CERT` is the home folder.
  It was taken as a folder named `~` before.
- Every `uvx` command in the README, in `--help` and in the error messages now names the
  Python version: `uvx --python 3.13 as-mcp-server`. On a machine without Python a recent uv
  picked Python 3.15, for which two pinned dependencies have no ready-made build, and the
  install failed without a compiler. If you registered the server as `uvx as-mcp-server`,
  add `--python 3.13` to the entry. On macOS the keyring may ask once after the change.

## [0.1.0] - 2026-10-05

First public release. Read-only: no tool changes anything on the server.

### Added
- Thirteen MCP tools for OpenVPN Access Server 3.1+ (Web API v0.2): `connection_info`,
  `login`, `get_status_overview`, `get_server_status`, `get_server_info`,
  `get_active_vpn_connections`, `get_log_reports`, `get_license_info`, `list_users`,
  `list_groups`, `get_default_user`, `list_access_rulesets`, `list_access_rules`. Every
  parameter carries a description in the MCP input schema (format, default behaviour and
  the API field it maps to).
- Command line: `as-mcp-server` (stdio server), `setup` (one-time credential storage,
  verified with a real login), `setup --clear`, `check`, `--version`.
- Credential storage: URL and username in `~/.config/as-mcp-server/profiles.toml`, password
  in the OS keyring (service `as-mcp-server`); `OPENVPN_AS_URL`, `OPENVPN_AS_USER` and
  `OPENVPN_AS_PASSWORD` override field by field.
- TLS options: verification on by default, `OPENVPN_AS_CA_CERT` for private CAs,
  `OPENVPN_AS_INSECURE=true` with a loud warning; `OPENVPN_AS_TIMEOUT`, `OPENVPN_AS_LOG_LEVEL`,
  `OPENVPN_AS_CONFIG_DIR`.
- Second sign-in steps: Access Server's own authenticator (a six-digit TOTP code through
  `login(totp_code)`) and challenges from a RADIUS, LDAP or PAM back end, whose prompt (for
  example `Enter your PIN`) is quoted to the agent word for word and answered as typed.
  `check` and `setup` prompt with the server's text. The answer goes to the challenge the
  server already issued, so a push-based back end is not triggered twice.
- Session renewal in the background: the client renews Access Server's short-lived tokens
  (10 minutes by default) before they expire, so an MFA account is asked for a code once per
  renewal window (4 hours by default). `connection_info.session` shows the state.
- Clear error texts: each one says what happened and what to do next. A SAML-bound account
  is refused with a message that no code can help, and the agent is told to stop.
- Tool calls are rate limited: 30 in a row, then 30 per minute, as the MCP specification
  requires. A refused call is a tool error that names the wait and tells the agent to stop
  repeating itself; initialize and the tool list are never refused.
- Server instructions that keep the agent on what the tools show: they tell it never to
  describe how to change Access Server (Admin UI steps, `sacli` or shell commands, file
  paths, config keys), also when the user asks how or when it would offer a change itself,
  and to link https://openvpn.net/as-docs/v3/ instead, since steps from memory are often for
  Access Server 2.x. Asked whether a user is locked out, the agent is told to call
  `get_log_reports` and `list_users` first and report what they show.
- `get_log_reports` explains that a record with the error `challenge` (or `Challenge`) is the
  first step of an MFA or RADIUS sign-in, not a failed login. A refused MFA code or challenge
  answer says that Access Server refuses a correct answer the same way once the account is
  locked, and points to the `LOCKOUT` log record instead of another attempt.
- The published package requires exactly the dependency versions it was tested with, so a
  new upstream release cannot reach users untested.

### Security
- Tool responses are redacted at any depth: `totp_secret`, `mfa_secret`,
  `pvt_google_auth_secret`, `password`, `auth_token`, `subkey`, and the `value` and
  `default_value` of configuration items whose key name looks like a secret (`*secret*`,
  `*password*`, `*passwd*`, `*bind_pw*`, `*token*`, `*_key`, `*.key`, also with a trailing
  version or index such as `acme.eab_hmac_key.2.9.0`), of `subscription.bundle` /
  `subscription.saved_state`, and of any item Access Server itself marks with a
  `redacted_value`.
- `challenge_context` is treated as a secret in every error text.
- `login` refuses a TOTP code that is not exactly six digits before any request is sent, so
  a mistyped code does not count as one of the five failed attempts that lock the account
  for 15 minutes.
- Client-chosen text in the log and in the connection list (username, certificate name,
  platform, version, proxied address) reaches the agent only when it looks like a plain
  value. The certificate name is checked under both spellings Access Server uses for it
  (`common_name`, `commonname`). Access Server logs a failed login with the username exactly as typed and without
  credentials, so anyone could otherwise put text in front of the model. Anything else is
  replaced by `{"withheld": true, "length", "flags", "fingerprint"}` and counted in
  `withheld_values`; error text loses control characters and is capped at 300 characters.
  The server instructions and the tool descriptions tell agents to report withheld values
  and never guess them.

### Known limitations
- No tool can tell whether a user is locked out right now: Access Server keeps that state
  internal. The tool descriptions say so, and agents are told to report the evidence
  instead.
- Accounts that must sign in through SAML are not supported: a browser-based login cannot
  be completed from an MCP server.
- The withheld-value check is a heuristic: a short plain-looking string, such as a
  three-word username, passes and reaches the model as data.
- An MCP `ping` is answered with "Method not found" (FastMCP 4.0.3).
