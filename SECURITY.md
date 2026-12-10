# Security

Report vulnerabilities privately to security@openvpn.com. Do not open a public issue for
them. You will get an acknowledgement within five working days.

Threat model in one paragraph: the server runs on the administrator's machine with the
administrator's own Access Server credentials, started by the agent over stdio. There is no
network listener and no other user. The password lives in the OS keyring (or, by choice, in
the agent's configuration file); a session token lives in process memory only. Anything the
model is shown, it may send to its provider: tool responses are redacted for known secret
keys (`totp_secret`, `mfa_secret`, `pvt_google_auth_secret`, `password`, `new_password`, `auth_token`,
`subkey`, `challenge_context`) and, in `get_status_overview`, for configuration values whose key name looks like
a secret (`*secret*`, `*password*`, `*passwd*`, `*bind_pw*`, `*token*`, `*_key`, `*.key`,
`subscription.bundle`, `subscription.saved_state`; a trailing version or index such as
`.2.9.0` is ignored before matching) or that Access Server itself marks with a
`redacted_value`; Access Server hides some of these itself but returns the LDAP bind password
and the subscription bundle in clear text. The answer to a second sign-in step (an
authenticator code, or a PIN a RADIUS, LDAP or PAM back end asks for) passes through the
agent and therefore reaches the model provider. Text chosen by other people reaches the
model too: Access Server logs a failed login with the username as typed, without
credentials, and VPN clients report their own platform and version strings. Such text can
pose as log lines or instructions (prompt injection). `get_log_reports` and
`get_active_vpn_connections` therefore pass a client-chosen username, certificate name,
platform, version or proxied address only when it looks like a plain value and otherwise replace it with a
`{"withheld": true, ...}` marker that carries no part of the text; server-written error
text loses control characters and is capped at 300 characters. This is a heuristic: a short
plain-looking string still gets through. Text from the authentication server that Access
Server is set up with (RADIUS, LDAP, PAM) is passed as it is: the question of a second
sign-in step, and the error text of a failed sign-in in `get_log_reports`. Whoever controls
that server controls this text. Names and comments that administrators wrote, such as the
comment of a rule set or of a connection profile, are shown as stored too. Tool calls are rate limited (30 in a row, then 30 per minute) so a
looping agent cannot flood Access Server. Malware running as the same OS user is out of
scope, as for every local tool. So is an agent with a shell on the Access Server host: it
can run `sacli` and needs no MCP server for that, so do not give an agent such a shell.

## Write mode

Write mode (`OPENVPN_AS_WRITE_TOOLS=true`, off by default) lets the agent change users,
groups, passwords and MFA, connection profiles, sessions, access lists and domain rules. What
protects the server then:

- **Every change is shown for approval.** The server builds the approval text itself from the
  state it read (the server, the action, every target, `before -> after`, side effects) and
  asks through MCP elicitation, which the AI app shows to the person; the model cannot answer
  it. Names and values in the text are stripped of line breaks, control and invisible
  characters and cut to a fixed length, so a crafted name cannot add lines to it. The answer
  is bound to the call and to the state that was shown: other arguments, a changed state, a
  reused or unknown answer write nothing. So prompt injection can make a model propose a
  change, and cannot make it happen, as long as the app shows the question to a person. The
  server cannot check that: MCP gives it no way to prove that a person answered, and an app
  built or set up to answer "yes" by itself approves every change. Use an app that shows
  the question. `create_support_report` asks no question, because it changes nothing on
  Access Server.
- **`OPENVPN_AS_APPROVAL=auto` removes the person.** It is meant for automation the
  administrator trusts. It is limited in code: no administrator rights are given, MFA is not
  switched off, no authentication method is changed, autologin is not switched on, no
  autologin profile or link is created, no access list, rule set or domain rule is changed,
  no password or MFA is reset, no user, group or connection profile is deleted, and a
  change whose result cannot be computed is refused. Everything else, including blocking
  a user or a group, is done without a question. Do not combine `auto` with an agent that
  reads untrusted text, or with an authentication server you do not control.
- **The account the server signs in with cannot be locked out** in either mode: not blocked,
  deleted, demoted, moved or taken out of its group, switched to another authentication
  method, given a new password or an MFA reset, also not through its group (which cannot be
  blocked or deleted either).
- **Secrets never reach the model through a tool result.** Profile contents and their private
  keys, download links, generated passwords and the support report are written to files in
  `OPENVPN_AS_OUTPUT_DIR` (folder `0700` when the server creates it, files `0600`, never
  through a symbolic link, never over an existing file); results, approval texts, the audit
  log and the process log hold the path only. A password is never a tool parameter; a reset
  password is generated and goes to a file like the password of a new user. An MFA reset never
  keeps the new secret: the answer of Access Server is dropped unread, and the user sets up
  MFA again at the next sign-in. Access Server creates a user record for an unknown name on an
  MFA reset, so the server reads the user first and refuses a name without a record. This
  covers tool results only: an agent with file tools (Claude Code, Codex) can read the output
  folder like any other file of the user. Point `OPENVPN_AS_OUTPUT_DIR` outside the folders
  the agent works in, and delete a file once it has been delivered. On Windows the files rely
  on the permissions of the user profile.
- **Download links cannot be listed or revoked.** A link is limited to 7 days and 5 uses
  (24 hours for an autologin link) and is refused for autologin in `auto`. Blocking the user
  afterwards does not stop an unused link; the profile it returns cannot connect while the
  user is blocked.
- **Every change is recorded.** `<config dir>/audit.jsonl` (file `0600`) gets one line per
  item for every change the server tried, refused or saw cancelled, also when the tool call
  is interrupted while the change is being written: time, tool, target, outcome, approval
  mode, server, administrator, state before and after. Known secret keys are redacted. When
  the line cannot be written before the change, the change is not made.
  `create_support_report` changes nothing and gets one line per report too. Not recorded: a
  call turned down for its arguments alone, before any check (nothing was read or written).
  The file is local, is not rotated and is not protected against the user who owns it.
- **The server never repeats a write.** A request that times out is reported with the state
  read afterwards, and later items of the same list are not attempted.

Known gaps: moving a user into a blocked group, or a reset of `deny`, does not disconnect
running sessions (the tools name them; `block_user` and `block_group` do disconnect); a
changed access list applies only after a warm restart, so the old list holds until then; a
domain rule with `deny` acts on the name only and does not block the address; an Access Server version newer than the tested
ones is allowed with a warning; the approval text is plain text, and an app that renders
it as Markdown or HTML may show a crafted name differently from what was written (a name that holds invisible
characters or is cut is marked as such). VS Code 1.149.0 renders it as Markdown: a name can
appear in bold or as a link that can be clicked.
