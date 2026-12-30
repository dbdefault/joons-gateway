# JOONS Gateway 261220 (`joons-gateway`)

## Why this deployment is private (2026-12-21)

This JOONS 3.0 control plane starts at public revision `abe1d9b`. Routing
exceptions, default destinations and execution evidence describe our private
deployment, not the generic upstream contract. A misleading default could
send a record to the wrong vault or make the caller verify the wrong copy.
Review upstream changes here without publishing the internal routing policy.
Never commit live configuration, host inventories, tokens or state databases.
Check the advertised schemas, actual execution host and read-back destination
after rollout. Keep the last verified binary available for rollback and do
not relax access controls or change vault data to recover a deployment.

JOONS 3.0 MCP Gateway — a generic, open-source Rust control plane built on the official `rmcp =3.16.0` SDK.

## Maintenance and repair

Start with the [maintenance manual](MAINTENANCE.md) for architecture, security boundaries, recovery, module onboarding, tests, and rollback. For a broken instance, identify the exact config and database first; inspect `admin info` and `admin audit` locally, or `gateway.modules` and `gateway.audit` through an authorized MCP session. A healthy `/healthz` alone does not prove modules or authentication work. The example configuration refers to separately installed modules and is not a self-contained deployment.

## Capabilities

- **Zero-code module registration:** Connect verified JOONS 3.0 modules and upstream stdio MCP servers via TOML configuration without modifying Gateway Rust code.
- **Fault isolation & hot-reload:** File-watching (`notify`) and lock-free snapshot swaps (`arc-swap`) isolate individual module failures and support zero-downtime module updates.
- **Declarative authorization:** `cedar-policy` per-client access control.
- **Owner approval:** With the default settings each sensitive action requires a new owner password confirmation through the trusted owner service. Tickets expire after 120 seconds by default.
- **Minimal management surface:** Exposes exactly 9 `gateway.*` MCP tools (`gateway.info`, `gateway.clients`, `gateway.modules`, `gateway.audit`, `gateway.allow_callback`, `gateway.remove_callback`, `gateway.revoke`, `gateway.register`, `gateway.remove`), optional `menu.list`/`menu.get`/`menu.call` compatibility mode, and no `menu.search`.
- **Local recovery CLI:** Server-local administrative CLI operates directly against the SQLite state store even if OAuth or HTTP is unavailable.

## Architecture Decisions

See [docs/ADR-001-gateway-core.md](docs/ADR-001-gateway-core.md) and [docs/ADR-002-oauth-and-password.md](docs/ADR-002-oauth-and-password.md) for the official source evaluation of `agentgateway` and selection of the native `rmcp` architecture.

## Correlate a call with its audit record

Read `_meta["joons/trace"]` on an MCP tool result or `error.data.joons_trace`
on an invocation error. Pass its `request_id` to `gateway.audit` or run
`joons-gateway --config <config-path> admin audit --request-id <uuid>`.
The UUID is a gateway-generated lookup key for one invocation. It does
not authorize a request or make a repeated write safe.

`requested_host` is the configured label matching an explicit selection.
`resolved_host` includes default routing. An unknown name is never copied
into these fields. `executed_on` requires a reply or a recognized module
failure. A null value on a transport error leaves execution uncertain.
Check the saved state before retrying. `host_os` is set only for a known
local execution. An HTTP module using the implicit local target reports
an unknown execution location and a null host OS. Use the file or note
receipt to check the destination.
Paths, tool arguments and raw downstream error messages are omitted from
new invocation audit details.

`elapsed_ms` measures gateway handling through the outcome. `dispatch_ms`
covers the dispatch step, including transport and response verification.
Neither number includes audit persistence or the client round trip.
When `audit_recorded` is false, inspect storage while preserving the
original operation result. A recording error does not undo a write.

For failed and denied invocations the gateway logs a request ID, phase and
outcome at WARN. It excludes rmcp events even with verbose tracing and
discards local module and SSH child stderr, which can contain request
payloads. The MCP reply retains its diagnostic fields. For startup failures
check module status and reproduce with synthetic data in isolation.
Standalone programs and external service logs have separate logging policies.

## Quick Start

Before running `admin info` or `admin audit`, verify the exact config and
database path: even these commands can create or initialize the SQLite database
and insert the `local-admin` client. See [`run_admin`](src/admin.rs#L86) and
[`StateStore::open`](src/store.rs#L90).

```bash
# Run local recovery CLI
joons-gateway --config config/gateway.example.toml admin info

# Run MCP server over stdio (JOONS 3.0 standard)
joons-gateway --config config/gateway.example.toml serve

# Run HTTP Streamable MCP + async approval web endpoint
joons-gateway --config config/gateway.example.toml serve-http --listen 127.0.0.1:8780
```

Management tools: `gateway.clients` includes per-client activity (active
approvals, audit call count, last seen) from SQLite aggregates;
`gateway.audit` filters by request ID, client, tool, and outcome; `gateway.revoke`
supports `mode=client|approvals|restore`; callback URIs are validated with
the `url` crate (HTTPS, or HTTP on loopback only) and can be removed with
`gateway.remove_callback`; `gateway.remove` unregisters a module at
runtime (also remove it from the config file to survive restart). The
local recovery CLI mirrors these (`admin revoke --mode`, `admin
remove-callback`, `admin audit --client-id/--tool-name/--outcome`).

## Remote PC routing (`target_pc`)

Keep one OAuth connection per AI client. Register hosts under [[hosts]]
and supply the absolute executable paths in each host's [hosts.module_commands].
The gateway starts each selected module over SSH using its configured alias.
Clients never need credentials for individual hosts. Each tool lists configured
targets in its target_pc enum. Registration alone does not guarantee availability.

* Files, Obsidian, Hands, Phone and Exec use the configured default host.
  The notes.guide tool prefers the local gateway. The inbox exception follows below.
* Search, Check, Developer, Release and Deploy prefer the local gateway.
  For remote media.ytdlp, install yt-dlp for the remote SSH account.
* Link uses device and VPN uses host through their central integrations.

For example, call developer.info with {"target_pc":"JOONS-EXAMPLE-A"}.
Verify executed_on in the response before using the result. An explicit
unavailable target must fail without silently running the operation elsewhere.
For ordinary note files and `wiki.sources`, an omitted `vault` can use the
selected host's `default_vault`. Omit `vault` entirely for `notes.guide`,
`notes.search_omnisearch` and `notes.search_rest`. The plugins select their
own vault. For `notes.search_cli`, use the desktop app's vault name or ID.
For `wiki.write`, pass the absolute path to the
dedicated wiki vault on the selected host. Calls missing other required
arguments return `INVALID_ARGUMENTS` with the missing fields first.
Omitting only `vault` returns `WIKI_ROOT_REQUIRED` before dispatch, even
with an explicit `target_pc`. Verify `absolute_path` in the write receipt.

### Optional compatibility menu

When enabled, `menu.list` accepts no fields and `menu.get` takes only `name`.
`menu.call` takes `name` and an optional `arguments` object. Put all tool
parameters inside that object, including `target_pc`. Unknown outer keys and
explicit non-object arguments are rejected before routing. Discovery uses
the same per-tool policy profile as invocation, including read-only tools in
modules that also provide writes.

### Optional inbox for new notes

Set `notes_inbox = "/path/to/vault/00_Inbox"` on exactly one `[[hosts]]`
entry, before its module commands. Use an existing writable directory.
Call `notes.write` with `{"mode":"create","path":"Example.md","content":"Text"}`.
Without `target_pc` or `vault`, a plain `.md` filename routes to this host
and folder before approval and audit. Plain text gets a quoted title from
the filename. Existing frontmatter is passed through; include a `title:`.
The gateway does not perform synchronization or summarization.

Explicit hosts or vaults, nested paths and append operations retain normal
routing. For later edits or reads supply the host and vault explicitly.
Remove `notes_inbox` to restore normal note routing. These inbox settings
apply only to `notes.write`.

## License

MIT — see [LICENSE](LICENSE).

Third-party license notices are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).



## Mixed tool contracts

A version 1 manifest defaults to read-only calls. Require at least one safe call.
For each state-changing tool declare `"metadata_only": true` and an exact
`input_schema` object. The live annotations must explicitly set readOnlyHint
to false and destructiveHint to true. Both probes validate the full catalog
before calling only read-only tools. Neither probe authorizes changes.
Older checkers reject the extended manifest. Upgrade both before use.

Developer requires --module and a matching contract entry with metadata_only
set to true, the same schema in schema, empty arguments and no expected or
output_schema field. Release records skipped mutation IDs in the receipt.
JOONS_CONTRACT_PROBE=1 selects an isolated stdio test configuration on
supporting servers. This does not validate a live deployment or OAuth.

Run `joons-developer check --server target/release/joons-gateway --contract gateway.contract.json --module module.json` from this repository. On Windows append .exe to the server path.

### File and note error details

For recognized Files and Obsidian failures, Gateway preserves the MCP
invalid-parameters or internal-error class across local, remote and menu
calls. Read `error.data.reason_code` or its equal `error_code`. Only these
two fields are relayed from recognized provider data. A host or path in
the message cannot set a structured code. Other failures may omit data.
Treat `WRITE_OUTCOME_UNKNOWN` as a reason to inspect the original target
before retrying. For `VERSION_MISMATCH` compare the content first.

## Direct execution for trusted administrators

Set `direct_execution = true` under `[gateway]` and restart to execute authorized administrator calls immediately. OAuth identity, revocation, scope, host selection, policy and audit checks still apply. Every authorized administrator can execute writes and manage clients without a second prompt. Use a private, trusted client roster. Disable the option and restart to return to ticket mode. Startup invalidates pending tickets.

Gateway object results include `executed_on` (the host handling the tool, distinct from the hosts measured by Check). Image content is preserved. Errors are signaled via MCP isError.

### Reading notes and files

`tools/list` supplies a fallback `outputSchema` for `notes.read` and `files.read`
when the upstream module does not declare one. The wire format does not change.
For example, a raw MCP result for an empty note has a **block array** and a
structured payload. Clients that unwrap results return only the inner object.

```json
{"content":[{"type":"text","text":"{\"vault\":\"/notes\",\"path\":\"empty.md\",\"size_bytes\":0,\"truncated\":false,\"content\":\"\",\"executed_on\":\"example-host\"}"}],"structuredContent":{"vault":"/notes","path":"empty.md","size_bytes":0,"truncated":false,"content":"","executed_on":"example-host"},"isError":false}
```

For each request, first handle transport timeouts, JSON-RPC errors and MCP
`isError`. Use `result.structuredContent` when present, otherwise validate the
unwrapped payload. `notes.read` returns a string in `content`. `files.read`
returns `stdout` with `exit_code: 0` when the external reader succeeds, or
`content` with `path` and `size_bytes` for the built-in reader. Check types,
not truthiness: `""` is a valid empty file. Missing text is a contract mismatch,
not evidence of a missing file. Distinguish explicit not-found and permission
errors. Verify `executed_on` against the intended host and check `truncated`
before comparing a complete document. Never repeat a write based on a missing
field. For concurrent calls, pair each response with its own request ID.
