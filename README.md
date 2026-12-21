# JOONS Gateway 261220 (`joons-gateway`)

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
`gateway.audit` filters by client, tool, and outcome; `gateway.revoke`
supports `mode=client|approvals|restore`; callback URIs are validated with
the `url` crate (HTTPS, or HTTP on loopback only) and can be removed with
`gateway.remove_callback`; `gateway.remove` unregisters a module at
runtime (also remove it from the config file to survive restart). The
local recovery CLI mirrors these (`admin revoke --mode`, `admin
remove-callback`, `admin audit --client-id/--tool-name/--outcome`).

## Remote PC routing (`target_pc`)

Register execution hosts with `[[hosts]]` in the gateway TOML (see
`config/gateway.example.toml`). `joons-files`, `joons-obsidian`, `joons-hands`, `joons-phone` and `joons-exec` tools
then accept `target_pc` (for example the fictional configured host names
`JOONS-EXAMPLE-A` or `JOONS-EXAMPLE-B`). The host marked `default = true` is used when the caller omits
`target_pc`. The gateway executes the same module on the selected PC
over SSH stdio MCP using the configured SSH alias and per-host module
command, injects the host `default_vault` into Obsidian tools when the
caller omits `vault`, binds the selected PC into the approval ticket
and audit record, and never falls back to another PC on failure.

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
Remove `notes_inbox` to restore the original default for all requests.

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
