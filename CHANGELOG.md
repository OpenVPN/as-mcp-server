# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.0] - unreleased

The first public release with write mode: it ships the write mode of 0.2.0 (below) and adds
access lists, domain rules, password and MFA resets, blocking a group and taking a user out of
its group.

### Added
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
  same rule set is named as one that has no effect.
- `block_group`: `deny` on a group, then the running sessions of the members it blocks are
  disconnected; a member with its own `deny=false` stays connected and is named. The group of
  the account the server signs in with is refused before the question: Access Server does not
  let an account block its own group.
- `reset_user_password`: a new generated password per local user, saved to a file; the old
  one stops working at once, a running VPN session stays connected.
- `reset_user_mfa`: the user sets up MFA again at the next sign-in; the new secret that
  Access Server returns is dropped. A name without a user record is refused before the
  request, because Access Server would create a record for it.
- `update_user(remove_from_all_groups=true)`: leaves users in no group at all; the server values
  apply from the next VPN connection.
- Automatic approval mode refuses every delete of a user, a group or connection profiles
  (`delete_user`, `delete_group`, `delete_connection_profiles`): a delete cannot be taken
  back. Blocking stays possible.
- Automatic approval mode refuses the access tools and the two resets. The account the
  server signs in with cannot get a password or MFA reset or be taken out of its group.
- `create_support_report` writes one audit line per report (`applied` or `failed`).
- Clusters: a node lists and disconnects only its own VPN clients, so the server now asks
  every node through the one it is signed in to. `get_active_vpn_connections` returns the
  clients of every node, each with `node`, and names a node that did not answer in
  `nodes_not_answering`. `block_user`, `block_group`, `delete_user` and
  `disconnect_vpn_sessions` end the sessions on every node; when a node does not answer the
  result is partial and names it. A single session in `disconnect_vpn_sessions` takes
  `node`, required in a cluster. `warm_restart` restarts every node, one item per node, and
  names a node that does not answer. A user whose session may be on a silent node is not
  called disconnected: `disconnect_vpn_sessions` refuses and names the node. A server that
  is in no cluster behaves as before.

### Changed
- An app that cannot show the approval question (Claude Desktop) is no longer told to set
  `OPENVPN_AS_APPROVAL=auto` for a change that automatic mode refuses too: the answer says
  that automatic mode does not help, gives the reason, and points to an app that asks or to
  the Admin UI.
- A change that writes what the Admin UI does not show (a deny entry of an access list, a
  domain rule of type `subdomain` or with the action `deny` or `bypass`) says so in the
  approval question and the result, and that `sacli` shows it.
- `update_group(deny=true)` is refused: use `block_group`, which also disconnects the members'
  sessions. `deny=false` and `reset_to_inherited` work as before.
- `update_user` warns when a user with an access list of its own changes group (moved, taken
  out, put into one): Access Server keeps giving the user an address from the pool it had
  until a warm restart, also at new connections (measured on 3.1.0 and 3.2.4).
- `warm_restart`, the server instructions and the README name the three changes that wait
  for a warm restart: a new group, a changed access list, and the address pool of a user
  with an access list of its own whose group changed. Domain rules do not wait for one.
  Before, `warm_restart` said "access rules" and that a moved user never needs a restart.
- Writes take turns across processes: the as-mcp-server processes of one computer that
  share the config dir write to the same Access Server one after another (a file lock, freed
  when a process ends). A process that waits longer than 60 seconds writes nothing and says
  so. Before, only the calls inside one process took turns.
- `save_access_ruleset` deletes a new rule set again when it cannot give it to its owners.
  This delete now has its own line in `audit.jsonl`: target `rule set <id>`, outcome
  `applied`, `failed` or `unknown_after_timeout`, and the same `batch_id` as the line of the
  save. Before, the id was only inside the error text of the failed save.
- The audit line of an approval answer that came too late, or belongs to no question, names
  the tool and holds no arguments. Before, it held the arguments as the client sent them, so
  a `login` call with a code left the code in `audit.jsonl`. Such a call for a tool the
  server does not have gets the protocol error as it is and leaves no line.
- The values that a user or a group inherits from the server are part of what you approve,
  for every write tool. They are read again right before the write; if one of them changed
  while the question was open, nothing is written ("Changed on the server since the
  preview; nothing was written."). Before, `create_user` and `create_group` showed
  `admin: false`, and a server default changed to `true` in the meantime made the new
  record an administrator.
- `update_group` reads the members of the group, and they are part of what you approve;
  the result shows them as `members` in `before` and `after`. If someone joins or leaves
  the group while the question is open, nothing is written. Before, a user who joined in
  the meantime got the new values of the group, and with an app of the older MCP protocol
  the account the server signs in with could be moved into the group and be locked out.
- The account the server signs in with is part of what you approve, for every write tool:
  its group and its nine values, each with where it comes from. If it changed while the
  question was open, nothing is written. Before, with an app of the older MCP protocol, an
  `update_group` on the group of this account could lock the account out when it stopped
  setting `deny_web` itself in the meantime.
- `block_group` names the members that set `deny=false` themselves as part of what you
  approve; the result shows them as `members_with_own_deny_false` in `before` and `after`.
  Before, a member that started to follow the group while the question was open was
  blocked although the question said it would not be, and with an app of the older MCP
  protocol it kept its VPN session.
- `modify_access_list` compares every entry in full before the write; the result shows a
  short `access_list_digest` in `before` and `after`. A line of the list shortens a long
  list of services, so a change behind the shown ones went unnoticed, and with an app of
  the older MCP protocol the write put the old entry back.
- `block_user` says in its description that `deny` alone refuses both new VPN connections
  and the sign-in to the web interface, and that `deny_web` is left as it is (measured on
  3.1.0 and 3.2.4). Before, an agent could read the unchanged `deny_web` as a mistake.
- A partial result of `block_user`, `block_group` or `delete_user` that tells the agent to
  call `disconnect_vpn_sessions` also says what the answer "no active VPN session" of that
  tool means: the user is already disconnected.
- A call with more than 100 items leaves no line in the audit log, like every call whose
  arguments are invalid by themselves. Before, the tools of 0.2.0 wrote one line `failed`
  for it and the new tools none.
- The approval question for several items says "K of N items need attention" right under the
  action line, followed by the warnings, so apps that show three lines show them.
- The approval question no longer cuts a line under an item at 300 characters without saying
  so: such a line holds up to 1200 characters, and a list in it (services of an access-list
  entry, owners of a rule set) ends with "and N more" when it does not fit.
- The server instructions of write mode name `block_group`, the warm restart after an
  access-list change, and that a domain rule with `deny` does not block an address.
- `requires-python` is `>=3.12,<3.15`: some dependencies have no Windows build for Python
  3.15, and an install there failed.
- README, as tested for this release: OpenCode 1.x is set up by hand, because with OpenCode
  1.19.6 `opencode mcp add` wrote a file that OpenCode refuses, and it does not show the
  approval question; Claude Desktop 18.19841.1 stops waiting for a tool after about 140
  seconds and a slow support report is then not saved; VS Code 1.149.0 shows the approval
  question as Markdown, so a name can look different from the stored one (also in
  SECURITY.md); uv may run the server on Python 3.15 although it is not supported.

### Fixed

- Two servers that save their first file to the same new output folder at the same moment
  no longer fail with `Cannot write to the output folder ...: File exists` or `it is not a
  directory`. Nothing was created on Access Server in that case, and a second try worked.
- `create_support_report` no longer saves a private key that Access Server leaves in the
  report. Access Server prints `acme.internal.private_key` and
  `acme.internal.cert_private_key` (a server with a Let's Encrypt certificate) in clear,
  while it replaces other secrets with `[redacted]`. Now the value of a setting whose name
  says private key, and every PEM block of a private key, is replaced with
  `[redacted by as-mcp-server]` before the file is written. The description of the tool
  says so.

## [0.2.0] - unreleased

Not published on PyPI; its content ships in 0.3.0.

Write mode: an administrator can let the agent change users, groups, connection profiles
and sessions. It is off by default, and every change is shown for approval first.

### Added
- Setting `OPENVPN_AS_WRITE_TOOLS` (default `false`): `true` registers thirteen more tools.
  `OPENVPN_AS_APPROVAL` (`prompt` or `auto`) and `OPENVPN_AS_OUTPUT_DIR`. The first two are
  shown by `connection_info` and `as-mcp-server check`.
- The approval question: before a change is written the server shows the server, the action,
  every target with `before -> after` and the side effects, and asks through MCP elicitation.
  Its first three lines carry the server, the action with the count and the first names, and
  the totals, because some apps show no more than that.
  The answer is bound to the call and to the state that was shown; a changed state is read
  again and refused. An app that cannot ask gets a fixed message and nothing changes.
- Automatic approval (`OPENVPN_AS_APPROVAL=auto`) with hard limits: nobody becomes an
  administrator, MFA is not switched off, no authentication method is changed, no user is
  created with a method other than the one it would inherit, autologin is
  not switched on, no autologin profile or link is created.
- The account the server signs in with cannot be deleted, blocked, demoted, moved to another
  group or switched to another authentication method, also not through its group.
- Connection profiles: `create_connection_profile`, `create_profile_download_link` and
  `delete_connection_profiles`. A profile or a link is saved to a file in the output folder
  (readable by its owner only) and the tool returns the path, never the content. The file
  name carries the kind of profile, in the words of the Admin UI (`profile-userlocked-` or
  `profile-autologin-`). A download link is what Access Server calls a Token URL. A name that
  is not an existing user is refused (Access Server itself would issue a profile to a group
  name or an unknown name). Download links are limited to 7 days and 5 uses (`autologin`: 24
  hours and 5 uses).
- Files in the output folder: the part of a file name that comes from a user name keeps
  letters, digits, `.`, `_` and `-`, and is cut at 160 bytes, so a long name in a non-Latin
  script still gives a file name the file system accepts. A relative
  `OPENVPN_AS_OUTPUT_DIR` is made a full path from the working directory of the server
  process, and the tools return full paths.
- Sessions: `block_user` sets `deny` and then disconnects the user's running sessions,
  because Access Server does not end a running session when a user is blocked; it reports a
  session that is still connected. `disconnect_vpn_sessions` takes usernames or single
  sessions and does not block. The text shown to the VPN user is fixed.
- Users: `create_user` (a list; an optional generated password goes to a file, a password is
  never a parameter), `update_user` (one change for a list of users, a move to another
  group, `reset_to_inherited`; `deny=true` is refused in favour of `block_user`) and
  `delete_user` (profiles, the user, then the user's running sessions, which Access Server
  would leave connected).
- Groups: `create_group`, `update_group` and `delete_group`. Access Server refuses the VPN
  connections of the members of a new group until it is restarted; `create_group` says so
  before and after the change.
- A change that blocks a user without disconnecting them (a move into a blocked group, a
  reset of `deny`, a block set on a group) names the connected users in the approval text
  and in `warnings`.
- `create_support_report`, registered only in write mode: saves the Access Server support
  report to a file and returns the path and the size, never the text. It changes nothing and
  asks no approval; the request may take up to 5 minutes.
- List calls: up to 100 items with one approval, every item checked before anything is
  written, a result per item, nothing repeated after a timeout.
- An audit log, `<config dir>/audit.jsonl`: one line per item for every change the server
  tried, refused or saw cancelled.
- A 404 that names a missing object quotes Access Server instead of pointing at the server
  version.
- Two read tools, always on: `list_connection_profiles` (who holds which connection profile;
  never the profile file or its key; serials are strings of digits) and `list_access_lists`
  (IPv4 access lists of users and groups, with a note that the global IP/subnet rules are
  server settings read with `get_status_overview`, and that IPv6 access lists are not
  returned by the API).
- `warm_restart`: a warm restart of Access Server, for a new group. No other tool restarts
  the server. It asks for approval in every mode, also with `OPENVPN_AS_APPROVAL=auto`, and
  the question says how many VPN clients are connected.
- The server remembers the groups it created since the last restart
  (`<config dir>/fresh_groups.json`, kept between sessions, cleared by a restart made
  anywhere). `create_user` and `update_user` that put a user into such a group say that the
  user cannot connect until a warm restart; in automatic approval mode they are refused. A
  group created in the Admin UI is not known and gets no warning. A group deleted with
  `delete_group` and created again under the same name before any restart is not treated
  as new: Access Server still accepts its members (measured on 3.1.0 and 3.2.4). The
  question and the result of `create_group` say that Access Server keeps the access rules
  of the deleted group until a warm restart.
- `update_user` that moves a connected user to another group says that the running session
  keeps the old access until it ends. A restart does not move a running session to the new
  group (measured on 3.1.0 and 3.2.4); after other changes, such as access rules, a warm
  restart can still reconnect a user.
- `docs/testing.md`: the manual checklist for the approval question in real apps.

### Changed
- In automatic approval mode `delete_group` is refused when a member would lose MFA, a
  block or its authentication method with the group. A person can still approve it.
- Switching MFA on for the account as-mcp-server signs in with (directly or through its
  group) is refused in automatic approval mode, and the approval question warns that the
  next sign-in will need an MFA code.
- The server instructions for "what can user X reach" now send the agent to
  `get_status_overview` for the global IP/subnet rules (the configuration keys
  `vpn.server.routing.private_network.<N>`, `vpn.server.routing.routed_subnets.<N>` and
  `vpn.server.routing.private_access`)
  instead of to the Admin UI.
- The thirteen tools of 0.1.0 are unchanged, in both modes, except two descriptions:
  `get_server_info` now says that its hostname is the machine's name and that the address
  VPN clients connect to is the configuration key `host.name` (an agent answered "what is
  the host name" with the container name); `list_users` now says that access lists are not
  part of its answer and names `list_access_lists`.
- The yes/no field of the approval question has the default "no". An app that puts its
  selector on the default (Codex put it on "True", so Enter approved) now starts on "no".
- README: `opencode mcp add` writes `opencode.json` in the current folder, not the file in
  `~/.config/opencode`; and a warning not to put the password into that file.
- The approval question of `update_user` and `update_group` shows the change in its third
  line (`Total: admin false -> true`), so that it is visible in apps that show only three
  lines.
- The server instructions and README said that five failed logins lock an account. Measured
  on 3.1.0 and 3.2.4: the sixth one does. The instructions now say "more than five".
- `as-mcp-server --help` and the package description no longer call the server read-only:
  it is read-only until `OPENVPN_AS_WRITE_TOOLS=true`.
- README: Claude Desktop stops waiting for a tool after about 80 seconds, so a slow
  `create_support_report` shows no result there although the file is saved; and where
  OpenCode keeps a project entry and a user entry.
- README no longer promises the per-request `DEBUG` lines in the MCP log file of Claude
  Code: that file keeps only what the server wrote while it started.
- README says that the own account is recognised without looking at letter case, and that a
  list is refused as a whole when one of its items changed while the approval question was
  open; items written before a failure are not rolled back.
- An Access Server version that cannot be read is treated as below the supported minimum.
- FastMCP 4.1 or newer is required.
- Tested on Access Server 3.1.0 and 3.2.4.

### Fixed

- An invalid `OPENVPN_AS_*` variable (for example `OPENVPN_AS_WRITE_TOOLS=maybe` or
  `OPENVPN_AS_APPROVAL=never`) is reported as one line that names the variable and the
  allowed values, with exit code 1, instead of a Python traceback.
- `OPENVPN_AS_LOG_LEVEL` now sets the level of as-mcp-server's own lines only. Libraries
  log from WARNING up, so `DEBUG` no longer prints the HTTP library's lines with response
  headers, and `INFO` no longer prints full request URLs.
- `as-mcp-server setup` and `check` without a terminal (for example `setup --url ... --username
  ... </dev/null`) ended in a Python traceback when they had to ask for something. They now
  print one line that names the missing answer and exit with code 1. A password piped into
  `setup` is read without a warning.
- A `~` at the start of `OPENVPN_AS_OUTPUT_DIR`, `OPENVPN_AS_CONFIG_DIR` or
  `OPENVPN_AS_CA_CERT` is the home folder. It was taken as a folder named `~` before.
- An approval answered more than 10 minutes after the question (MCP protocol 2026-07-28)
  was turned down with the bare protocol error "Invalid or expired requestState" and left no
  audit line. The error now says what happened and what to do, and the attempt is in the
  audit log as `refused_no_approval`.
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
