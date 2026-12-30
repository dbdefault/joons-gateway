# Maintenance manual

This guide is for an agent with this public repository and no assumed deployment knowledge. Source is authoritative; inspect the checkout and installed versions before changing anything. Paths below are repository-relative unless stated otherwise. The gateway is a control plane, not the implementation of its downstream modules, an OAuth server, or an owner password service.

## Safety and prerequisites

Do not install, build, run tests, start services, call endpoints, modify state, or deploy without the operator's authorization. First identify the affected installation, config path, working directory, running binary and revision, service account, database, authorization server, owner service, and module binaries. None are supplied by this repository. Protect configuration, database, logs, tokens, and ticket IDs; output may contain sensitive client identities, paths, and audit details. Never paste credentials into commands, logs, or issues.

The [example config](config/gateway.example.toml) names separately supplied programs and illustrative hosts and paths. It is not proof that any exist. Relative `state_db` and `policy_file` resolve against the config file's directory, not the shell's directory ([`GatewayFileConfig::load`](src/config.rs)). Other paths and executables have their own process/OS resolution; verify them in the actual service context. The example's database resolves to `config/gateway-state.db`.

Local admin commands are not purely read-only: opening the store creates/initializes the database if absent, sets SQLite pragmas, and ensures the `local-admin` client exists ([`StateStore::open`](src/store.rs)). Even `admin info` can therefore create or modify state. Do not use an unverified config path or run these commands against an unfamiliar database. A normal Cargo test builds code, may spawn children and bind local sockets; the integration suite may build its separate echo example ([tests](tests/integration.rs)). This manual describes future checks, not checks already performed.

## Map of the system

* [`src/main.rs`](src/main.rs): Clap entry points `serve`, `serve-http`, and server-local `admin`; logs go to stderr. `JOONS_CONTRACT_PROBE=1` affects `serve` only, creating a temporary isolated config.
* [`src/server.rs`](src/server.rs): `GatewayRuntime::initialize`, MCP discovery, tool schemas, client authorization, Cedar decision, ticket enforcement, dispatch, and audit. The nine built-in `gateway.*` tools are listed in `builtin_tools`. Optional `menu.list`, `menu.get`, and `menu.call` are compatibility wrappers, not another authorization bypass.
* [`src/http.rs`](src/http.rs) and [`src/auth.rs`](src/auth.rs): Streamable HTTP, bearer verification and session binding; owner approval endpoints have a separate credential boundary.
* [`src/config.rs`](src/config.rs), [`src/policy.rs`](src/policy.rs), [`src/approval.rs`](src/approval.rs), [`src/store.rs`](src/store.rs): configuration, Cedar, single-use tickets, and SQLite state. [`src/registry.rs`](src/registry.rs): downstream lifecycle, catalog and dispatch.
* [`module.json`](module.json), [`gateway.contract.json`](gateway.contract.json), and [`schema/module.schema.json`](schema/module.schema.json) describe the gateway's module/contract metadata, not the deployed module roster. [`STANDARD.md`](STANDARD.md) and the [architecture decisions](docs/ADR-001-gateway-core.md) provide additional context.

At startup the runtime loads config, opens SQLite, loads policy, creates the OAuth verifier and probes configured modules. A failed individual module is isolated; startup can still succeed. `serve` speaks MCP on stdio; `serve-http` serves `/mcp`, `/healthz`, protected-resource metadata, and, outside direct mode, approval routes. Both start a config watcher. The registry connects to each enabled module, performs MCP handshake and `tools/list`, then publishes an `ArcSwap` snapshot. Unchanged modules are reused; a failed replacement retains a previous live instance when available. The published status can therefore be `running: true` with an update error: inspect `revision` and `last_error`, not merely `running`. A new failed module has `running: false`. See `ModuleRegistry::sync_modules` in [`src/registry.rs`](src/registry.rs).

Tool names are passed through, not automatically namespaced. On duplicates, the first configured live module wins and later duplicates are skipped, although their module `tool_count` counts their own catalog. The exposed tool set changes only when name/revision pairs change for notification purposes. Downstream calls still execute in the downstream process or remote host: gateway policy, routing, and approval do not replace the module's own validation, permissions, or security controls.

## Configuration and reload

[`config/gateway.example.toml`](config/gateway.example.toml) shows sections and examples; [`src/config.rs`](src/config.rs) defines defaults and validation.

* `[gateway]`: `state_db`, optional `policy_file`, `public_base_url`, `approval_ttl_secs` (1–600, default 120), `owner_id`, `expose_menu_compat`, `direct_execution` and optional `owner_token_sha256`. A nonempty configured digest takes precedence over `JOONS_OWNER_TOKEN_SHA256`. Keep the owner token itself outside TOML.
* `[oauth]`: `issuer`, `audience`, `jwks_uri`; verification is enabled only when both issuer and JWKS URI are nonempty. Partial configuration is therefore disabled, not partially protected. An empty audience skips audience validation. Use the actual authorization server and intended audience; do not infer one from examples.
* `[ntfy]`: `server_url` and `topic` enable best-effort notifications when both are nonempty; notification failure does not approve or cancel a ticket.
* `[[modules]]`: unique `name`, `transport` (`stdio` or `streamable-http`), `executable` and `args` or `url`, plus `target`, `profile`, `revision`, `enabled`, `env` and `header_envs`. Defaults are stdio, local, read-only, revision `000000`, enabled, and empty arguments. HTTP header values come from environment variables named by `header_envs`. A stdio child gets a restricted inherited environment plus configured `env`, not the full parent environment. Treat `env` values as configuration, not a secret store.
* `[[hosts]]`: if present, exactly one default is required, names must be unique after case/`JOONS-` normalization, and remote entries require a safe SSH alias. `local`, optional `ssh_config`, `default_vault`, and module-to-executable `module_commands` control execution. These are operator-managed resources, not discovered machines.

The watcher observes modifications to the config filename, validates a full replacement, and ignores invalid TOML/config while retaining the previous config. A successful config reload attempts policy reload and module sync. An invalid new policy leaves the previous policy active; a missing policy file instead selects the built-in default policy, which permits admins for the three standard profiles. This fallback can broaden access relative to a custom policy: verify the policy path and effective revision. The policy file itself is not watched independently; trigger a config reload after an authorized policy change. A changed policy revision invalidates unused approvals. See `LiveConfig::start_watcher`, `GatewayRuntime::apply_config_reload`, and `PolicyEngine::load`.

Do not assume all settings hot-reload: the database, OAuth verifier, and direct-execution mode are constructed at startup. Restart under the operator's change procedure for these changes. Reload is not an atomic transaction across policy and module connections, and filesystem event behavior can vary; verify actual status rather than assuming a save took effect.

## Authentication, policy, approval, and routing

HTTP `/mcp` with OAuth enabled requires a bearer JWT with a matching JWKS `kid`, permitted algorithm, valid issuer and expiry, configured audience when nonempty, distinct nonempty `iss`, `sub`, and `client_id`, and `mcp:admin` scope. The client must also exist in SQLite, be unrevoked and have role `admin`. Sessions bind issuer, subject, and client ID. JWT verification fetches JWKS; a JWKS outage can block authentication. The gateway delegates token issuance, consent, and registration to external systems; it does not provide them. See `OAuthVerifier::verify_bearer` and `oauth_bearer_guard`.

When OAuth is disabled, HTTP startup refuses a non-loopback bind or non-local `public_base_url`; `/mcp` uses the local identity instead of bearer verification. This is development mode, not remote authentication. Stdio also uses `local-admin` when OAuth is disabled; with OAuth enabled a missing verified identity is rejected. Protect access to the local process and database.

Every invocation checks its client record and Cedar policy. The default policy allows role `admin` for `read-only`, `admin-read`, and `approval-required` profiles. For an `approval-required` module, an upstream tool explicitly annotated read-only is treated as read-only; other tools retain the module profile. Correct upstream annotations and profiles are security-critical. A custom policy receives client ID and role, tool name and profile, not arbitrary deployment context ([`PolicyEngine::is_allowed`](src/policy.rs)).

In ticket mode, a sensitive call returns `approval_pending`, a ticket ID, expiry, target and approval URL. The trusted external owner service must authenticate the owner and POST to the private approval endpoint using its independent owner token; the gateway verifies the configured digest, not a password itself. Keep that endpoint and credential private. Alternatively an authorized local operator can use `admin approve-local` with the matching owner ID and token file or `JOONS_OWNER_TOKEN`. Retry the exact same call with `approval_ticket`; it is single-use and bound to client, owner, tool, target, arguments including caller issuer/subject, module revision and policy revision. A changed argument or host, expiry, consumption, revocation or policy change can reject it. Never bypass approval by changing profiles or annotations to make a call work.

`direct_execution = true` is a startup-only trust decision: authorized administrators bypass per-operation tickets, including management changes; startup invalidates unused tickets and approval endpoints are absent. OAuth, client, policy and audit checks remain. It is not a troubleshooting shortcut.

Gateway `target_pc` routing covers `joons-files`, `joons-obsidian`, `joons-hands`, `joons-phone`, `joons-exec`, and only `media.ytdlp` in `joons-search`. For `media.ytdlp`, omission keeps execution local (Seattle); remote hosts need a `joons-search` module command and `yt-dlp` available to the SSH account. No hosts means legacy local operation. The selected default or explicit host is bound to ticket and audit target; local uses the running module, remote starts the configured module executable with fixed `serve` over SSH stdio MCP. There is no fallback to another host. Obsidian gets `default_vault` when omitted except for `notes.search_cli`. This routing is separate from a module's `target` metadata and from its internal operations. See `routes_pc`, `GatewayServer::invoke_inner`, and `ModuleRegistry::call_downstream`.

### Check one call across a mixed deployment

Use the exact lowercase UUID v4 in the trace. The request filter combines
with the other filters before the result limit. Only the returned records
are filtered. Summary counters always describe the full history. Both
direct calls and `menu.call` produce one row per invocation, including
routing failures and pending approvals. An approval retry has its own ID.

On first open the store adds `audit_invocations` using the existing audit
row as a foreign key. Both inserts commit together. Older audit rows are
preserved without a trace. There is no parsing of legacy error text or
backfill of private data. The original `audit_log` columns remain usable
by the prior binary. Use SQLite foreign keys during authorized retention
work so deleting an audit row also removes its trace.

Audit metadata does not include a callback URL, file path, payload or raw
unrecognized PC name. Existing client attribution remains. Check the
original receipt privately for the path. Transport or authorization
failures before tool invocation do not have a tool request ID. If a client
discards metadata, use an authorized audit query with its tool and outcome.

## Repair starting points and failure matrix

After authorization, use the exact config used by the service. Replace placeholders, and run from the installation's appropriate directory:

```text
joons-gateway --config <config-path> admin info
joons-gateway --config <config-path> admin clients
joons-gateway --config <config-path> admin audit --limit 20
joons-gateway --config <config-path> admin audit --tool-name gateway.register --outcome error
```

`admin info` reports build, resolved state path, configured module count and optional stats; `clients` reports client records and callbacks; `audit` returns `summary` and `records`. These commands open and can initialize/mutate the database as described above. Configured count is not running count. Audit is best effort in several paths and is not evidence that every event was recorded. CLI recovery operates locally on SQLite, without OAuth/HTTP; control OS access accordingly.

| Signal | Investigate before changing anything |
| --- | --- |
| Startup config error | Exact path, TOML, relative DB/policy paths, unique module/host names, one default host, supported transport, TTL; [`GatewayFileConfig::validate`](src/config.rs). |
| Bind refused | OAuth-disabled listener and public URL must be loopback/local; check whether issuer **and** JWKS URI are set. Do not expose development mode. |
| `/healthz` says `ok` but calls fail | It reports process status, `oauth_mode`, `modules_running`, and `downstream_tools`, not an end-to-end check. Inspect module status, identity, policy and audit. |
| HTTP 401 | Missing/invalid bearer, `kid`, token claims, configured issuer/audience, JWKS availability or key; never disclose the token. |
| HTTP 403 | Missing `mcp:admin`, unregistered/revoked/non-admin client, or session principal mismatch. Check client record and identity, not just subject. |
| Tool absent or module not running | `gateway.modules` `last_error`, binary/URL, permissions, stripped child environment, HTTP header env names, handshake and `tools/list`; look for duplicate tool warnings. |
| Old revision still running | Failed replacement probe may retain old module; inspect `last_error` and revision. Restore a known-good config or repair the replacement; do not assume registration means healthy. |
| Policy denied | Check effective policy and role/profile. Missing policy file uses built-in policy; malformed reload retains old policy. Do not grant extra permissions merely to suppress the error. |
| Approval pending/rejected | Owner service/token, expiry, exact original arguments and caller, target, revision, policy and single-use state. Request a fresh approval when appropriate; don't replay a consumed ticket. |
| Remote failure or wrong target | Check selected/default host, SSH alias/config, remote command and module availability. No cross-host fallback. Investigate downstream permissions on that host. |
| DB errors | Confirm exact resolved DB, filesystem permissions and locks. SQLite uses WAL and a 5-second busy timeout; preserve the database and WAL consistently before recovery. Do not delete state or hand-edit approval tables. |

Health and metadata can be inspected only when authorized, for example `curl --fail --silent http://127.0.0.1:8780/healthz` and `curl --fail --silent http://127.0.0.1:8780/.well-known/oauth-protected-resource`, adjusted to the actual listener. These are live requests; neither proves a client can authenticate or a module can execute. Metadata advertises `resource`, `authorization_servers` and `mcp:admin`.

## MCP examples and local recovery

MCP tool success allows `isError: false` or an omitted `isError`; neither alone proves the downstream operation succeeded.

Use an already authorized MCP client and the actual server's discovered schemas. These are tool calls, not shell commands:

```jsonl
{"name":"gateway.info","arguments":{}}
{"name":"gateway.modules","arguments":{}}
{"name":"gateway.audit","arguments":{"limit":20,"outcome":"denied"}}
```

Expect structured results: `gateway.info` includes revision, policy revision and counts; `gateway.modules` includes each module's `running`, `revision`, `tool_count`, and `last_error`; audit includes records and summary. `isError` and downstream error content must also be inspected. Never treat a successful transport or `registered: true` alone as proof a module is usable.

The local CLI also offers `add-client`, `revoke --mode client|approvals|restore`, `allow-callback`, `remove-callback`, `approve-local`, and `invalidate-approvals` ([`AdminCommand`](src/admin.rs)). These change state; require explicit authorization and verify exact target and intended consequences. For example, `joons-gateway --config <config-path> admin revoke <client-id> --mode client` revokes that client and invalidates its approvals; `--mode restore` restores it. `invalidate-approvals` invalidates all unused approvals. Do not put owner tokens in command arguments. Callback validation accepts HTTPS or loopback HTTP; adding one here does not configure the external authorization server.

## Built-in tool inventory and repair reference

This is the complete set of nine IDs in [`module.json`](module.json), not the optional `menu.*` tools or downstream catalogs. The advertised input schemas are built by `GatewayServer::builtin_tools` in [`src/server.rs`](src/server.rs); the read-only schemas are also described in [`gateway.contract.json`](gateway.contract.json). In the schemas below, arguments are JSON objects, unspecified properties are disallowed, and only explicitly marked fields are required. These are advertised schema constraints: `invoke_inner` extracts fields directly and does not itself perform a general JSON Schema validation pass. Do not assume every declared `minLength`, type, or `additionalProperties` rule is enforced by that handler.

Common authorization: HTTP bearer/session checks where enabled, an existing unrevoked client, and an allow decision from Cedar apply to all calls. The default policy permits admins. `gateway.info` and `gateway.modules` use the `read-only` profile; `gateway.clients` and `gateway.audit` use `admin-read`; the other five use `approval-required`. In ticket mode, mutations issue or consume an approval bound to the exact request and caller; direct mode removes `approval_ticket` from advertised schemas and bypasses the ticket for authorized admins. In direct mode `gateway.revoke` advertises only `client` and `restore`, and rejects `approvals`. See `resolve_profile`, `invoke_inner`, and `direct_tool` in [`src/server.rs`](src/server.rs).

Read-only means no intended management change, not no writes at all: successful calls and many failures are audited on a best-effort basis. Approved checks below are live calls and can produce audit entries; CLI alternatives also open/initialize SQLite as noted above. Compare before/after state without exposing client details or credentials. Do not call a mutating tool merely to test its validation or authorization: an initial call can create an approval ticket, and direct mode can execute immediately. Obtain separate authorization for every state change, including rollback.

### `gateway.info`

* **Inputs:** `{}`. **Effect:** returns build identity, uptime, OAuth/direct mode, caller identity, policy revision, registry counts, host configuration summary and optional store stats. It does not verify every upstream. **Safe verification:** authorized `{"name":"gateway.info","arguments":{}}`; compare `revision`, `commit`, `policy_revision`, `modules_running` and `downstream_tools` with the intended baseline. `stats` can be null on a store error. The result is observational apart from audit.

### `gateway.clients`

* **Inputs:** `{}`. **Effect:** returns `clients`, `activity`, and `allowed_callbacks`, not live OAuth token scopes or effective per-tool Cedar permissions despite the tool description. Client records include role and revocation; activity aggregates active approvals, audit call count and last-seen time. If activity lookup fails, the handler returns an empty activity list, not necessarily proof of inactivity.
* **Safe verification:** authorized `{"name":"gateway.clients","arguments":{}}`; compare the exact client ID, role and `revoked` flag, and callback list with the approved roster. `admin clients` is a local fallback with the store-opening caveat. No access state is intentionally changed; audit and output confidentiality still matter. Source: `list_clients`, `client_activity`, and `list_callbacks` in [`src/store.rs`](src/store.rs).

### `gateway.modules`

* **Inputs:** `{}`. **Effect:** returns `modules` status entries, not a complete tool catalog. **Safe verification:** authorized `{"name":"gateway.modules","arguments":{}}`; compare `enabled`, `running`, `revision`, `tool_count`, and `last_error` to the intended config, then inspect the authorized MCP tool list. A retained previous module may be running with an update error. The call is observational apart from audit.

### `gateway.audit`

* **Inputs:** optional `limit` integer 1–200; `client_id` and `tool_name` strings; `outcome` one of `ok`, `denied`, `approval_pending`, `error`. The handler defaults limit to 50 and clamps it to 1–200. **Effect:** returns newest matching `records` and an unfiltered, database-wide `summary`; filters do not scope summary counts. The invocation's own audit record is written after the query, so it is not in that response.
* **Safe verification:** authorized `{"name":"gateway.audit","arguments":{"limit":20,"tool_name":"gateway.revoke"}}`; inspect records for relevant outcome and time, recognizing audit is best effort. It does not undo actions and is observational apart from its own audit entry. See `list_audit_filtered` in [`src/store.rs`](src/store.rs).

### `gateway.allow_callback`

* **Inputs:** required `uri` string, minimum length 1 in the advertised schema; optional `approval_ticket` string in ticket mode. **Validation:** `validate_callback_uri` parses a URL, requires a host and HTTPS or HTTP with host exactly `localhost`, `127.0.0.1`, or `::1`, and rejects embedded credentials and fragments. Ticket and common authorization rules also apply.
* **Effect:** inserts or replaces the exact URI in SQLite with the caller as `added_by` and a new timestamp; successful response has `allowed: true`. This is a gateway allowlist entry, not automatic configuration of the external authorization server. Repeating the operation can replace its metadata.
* **Safe verification:** after an independently approved change, inspect `gateway.clients` `allowed_callbacks` for the exact URI and metadata and inspect `gateway.audit` for the operation; `allowed: true` alone does not validate an external OAuth flow. **Reversibility:** the entry can be removed with a separately authorized `gateway.remove_callback`, but the previous metadata or any external effects are not automatically restored.

### `gateway.remove_callback`

* **Inputs:** required `uri` string, minimum length 1 in the advertised schema; optional `approval_ticket` string in ticket mode. **Validation:** common authorization and ticket checks apply; unlike addition, removal uses an exact string database lookup and does not call `validate_callback_uri`.
* **Effect:** deletes the matching SQLite allowlist entry and returns `removed: true` if a row was deleted, otherwise `false`; external authorization-server settings are not changed. **Safe verification:** after an independently approved change, compare `gateway.clients` `allowed_callbacks` and the audit record with the pre-change exact URI. Do not infer removal from a mere successful response. **Reversibility:** a separately authorized `gateway.allow_callback` can re-add a URI that satisfies current validation, but generates new metadata and cannot restore external side effects or the original record automatically.

### `gateway.revoke`

* **Inputs:** required `client_id` string, minimum length 1 in the advertised schema; optional `mode` enum `client`, `approvals`, or `restore`, default `client`; optional `approval_ticket` string in ticket mode. Common authorization and ticket checks apply; direct mode excludes `approvals` and tickets. For an existing target, the store rejects unknown modes; a missing target returns `found: false` before that mode check.
* **Effect:** `client` sets the client's revoked flag and marks its pending/approved tickets revoked; `approvals` marks those tickets revoked without changing the client flag; `restore` clears the flag but does not restore tickets. Response fields include `found`, `revoked` (true only for a found target in `client` mode), and `approvals_invalidated`. These database updates are separate statements, so investigate a reported error before retrying. See `StateStore::revoke_client_mode` in [`src/store.rs`](src/store.rs).
* **Safe verification:** after an independently approved change, check the exact client's `revoked` field and activity in `gateway.clients`, the response counts, and relevant audit records. A `found: false` response means no client was changed. Activity counts alone cannot identify every ticket or prove invalidation. **Reversibility:** a separately authorized `restore` can clear the client flag; it cannot revive revoked or consumed tickets. A new approval is required as appropriate. Revocation effects and past audit history are not erased by restoring access.

### `gateway.register`

* **Inputs** include a nonblank `name` and a transport. Omit `transport` to use `stdio` with a required `executable`. A `streamable-http` module needs an HTTP or HTTPS `url` with a host. Supply `args` as an array of strings (default `["serve"]`). The optional `target`, `profile` and `revision` strings default to `local`, `read-only` and `000000`. In ticket mode supply the `approval_ticket`. File-only settings such as `env` and `header_envs` are rejected.
* **Validation and effect** follow the usual authorization and approval checks. The handler validates field types and the candidate file configuration before updating the live registry. Invalid manifests leave the registry unchanged. A valid request replaces the same-name entry in a list derived from the file snapshot, potentially affecting other runtime-only changes. Check module provenance separately. A probe can fail after validation even when `registered` is true. A prior healthy same-name module may remain active.
* **Safe verification:** after an independently approved change, inspect the returned `module` status, then `gateway.modules`, logs and discovered names/schemas for expected revision, running state, tool count, `last_error`, and collisions. Only an explicitly authorized safe downstream call tests behavior. **Reversibility:** runtime changes can be replaced or removed by an authorized operation or config reload, but this does not undo actions already performed by a module; TOML is not updated and failed-probe retention is not a durable backup.

### `gateway.remove`

* **Inputs:** required `name` string, minimum length 1 in the advertised schema; optional `approval_ticket` string in ticket mode. Common authorization and ticket checks apply. **Effect:** resynchronizes the runtime registry from the config snapshot excluding that name; `removed` reports whether a matching status existed before the sync. This may also discard other runtime-only registry changes; it does not edit TOML or undo module actions.
* **Safe verification:** after an independently approved change, inspect `removed`, `gateway.modules`, and the authorized tool list; a later config reload or restart can restore a still-configured module. **Reversibility:** an authorized re-registration or reload of known-good config can restore a runtime route if its dependencies still work, but not reverse downstream side effects, session disruption, or state changes. Persistent removal separately requires an authorized config change.

## Add a module end to end

1. Establish ownership, trust, expected unique tool names, schemas, read/write annotations, transport, executable or URL, and least-privilege policy/profile. Obtain and independently verify the module and its prerequisites; this repository does not supply arbitrary modules or certify them.
2. In a disposable, authorized environment use the included [`examples/echo-mcp`](examples/echo-mcp/src/main.rs) as a reference: `echo.ping` is read-only, while `echo.mutate` writes a file. Do not invoke the latter as a harmless probe. Build/installing it is a separate authorized action.
3. Add a unique `[[modules]]` entry to the intended config using the [example](config/gateway.example.toml). For a local stdio module specify its executable, actual arguments, `profile = "approval-required"` if it can mutate, a meaningful revision, and `enabled = true`. For HTTP specify `transport = "streamable-http"`, URL and environment-variable-backed header mappings as needed. Ensure required environment and access are available to the service. A new arbitrary module does not acquire `target_pc` routing just by adding a host.
4. After the authorized change, inspect watcher logs and `gateway.modules`: expect the intended revision, `running: true`, a plausible tool count and no `last_error`; check discovery for exact unique names, schemas and annotations. Exercise only an explicitly safe read-only call with an authorized client and check audit. Module `tools/list` probing alone does not prove business functionality.
5. For a write, separately authorize a controlled test and owner approval; verify the operation's actual downstream effect and single-use semantics without repeating an uncertain mutation. On failure, restore the prior config and verify actual revision and catalog; failed replacement retention is not durable rollback after restart.

Alternatively `gateway.register` accepts `name`, `transport`, `executable`, `args`, `url`, `target`, `profile`, `revision`, and, in ticket mode, `approval_ticket`; it is an approval-required management call. For example:

```json
{"name":"gateway.register","arguments":{"name":"example","transport":"stdio","executable":"<verified-executable>","args":["serve"],"profile":"approval-required","revision":"example-v1"}}
```

The initial call may issue a ticket; after independent approval repeat the exact arguments plus `approval_ticket`. Registration updates the runtime registry, not the TOML, and its response may report `registered: true` even if `module.running` is false. It cannot set `env` or `header_envs`. A later config reload, another registry operation, or restart can replace runtime-only registration. Persist intentional configuration separately. `gateway.remove` similarly changes runtime only; remove the config entry for persistence, with authorization.

## GitHub-only repair handoff

When only GitHub repository access is available, use this as a handoff workflow, not permission to make changes or operate a deployment:

1. Locate the reported symbol and its callers in the repository at the affected revision. Trace the actual condition through the source links and existing tests; distinguish a gateway defect from a downstream module or deployment issue.
2. With authorization, propose the smallest repair on a branch or fork and open a pull request against the intended base. Keep secrets, private deployment data and unrelated changes out of the diff. If branch, fork, or PR access is unavailable, hand the proposed change to an authorized maintainer instead.
3. Review the entire PR diff, affected contracts and tests, and the actual GitHub check results. Report missing, skipped, failed or unavailable checks explicitly; a green check is not proof of behavior on an operator's system.
4. Ask an authorized maintainer to run the relevant native-platform tests in an isolated environment with the required toolchain and dependencies, using the verification guidance below. GitHub-only review cannot establish local runtime, OAuth, module or deployment behavior. Hand the operator the affected revision, diagnosis, PR and diff, prerequisites, test results and gaps, deployment impact, and rollback plan; do not deploy or access live state.
5. If a merged repair must be reversed, obtain approval and propose a GitHub revert PR for the exact merged change after checking later dependencies and conflicts. Review its diff and checks and repeat native verification. A source revert does not roll back a deployed binary, configuration, database or downstream effects: the operator must assess and separately authorize those actions using the rollback guidance below.

## Upgrades, tests, and rollback

Before an upgrade record current binary revision/commit, configuration, effective policy revision, module revisions and dependency versions; review changes and compatibility in the source and lockfiles. Plan a maintenance window, an independently usable known-good binary/config, and a SQLite-consistent backup including WAL state using an operator-approved procedure. Confirm the backup and restoration procedure in an isolated environment. Do not assume SQLite schema downgrade compatibility: [`StateStore::open`](src/store.rs) initializes tables, but this repository does not establish a general cross-version migration or downgrade guarantee. Coordinate external OAuth, owner service and modules separately. Restart can affect sessions and tickets; direct-mode startup explicitly invalidates unused tickets.

For an authorized isolated verification environment with Rust/Cargo, the locked dependencies and required toolchain already available, run from the repository root. Set `CARGO_NET_OFFLINE=true` in the test process environment as well: the integration helper invokes a separate Cargo build without an `--offline` argument.

```text
# POSIX shell
CARGO_NET_OFFLINE=true cargo test --locked --offline
# PowerShell
$env:CARGO_NET_OFFLINE = "true"; cargo test --locked --offline
```

Expected signal is Cargo exit 0 and passing test summaries; a missing cached dependency or incompatible toolchain is a prerequisite failure, not a product failure. Offline does not make the tests passive: they compile, spawn processes, use temporary files and local sockets. The integration helper may separately build the echo example; its own dependencies and lockfile must also be available. The ignored live-module test requires three external binaries (`JOONS_TEST_DEVELOPER_BIN`, `JOONS_TEST_RELEASE_BIN`, `JOONS_TEST_CHECK_BIN`) and is not covered by the default run. Tests cover, among other things, auth isolation, ticket binding, hot swap, HTTP upstream compatibility and direct mode; inspect [`tests/integration.rs`](tests/integration.rs) for exact coverage. Passing tests do not validate a particular deployment.

The repository's documented contract check, if the compatible external `joons-developer` and an already built gateway binary exist, is:

```text
joons-developer check --server target/release/joons-gateway --contract gateway.contract.json --module module.json
```

On Windows append `.exe` to the server path. This launches a server/probe and is not a static check. [`README.md`](README.md) describes the mixed read-only/metadata-only contract and compatible checker requirement. `JOONS_CONTRACT_PROBE=1` is supported by this gateway's `serve` path for an isolated temporary configuration; verify the checker's behavior and environment rather than assuming it. The contract check does not validate live OAuth, upstream modules, or deployment. Do not run builds, tests, probes, or live checks without approval.

After an authorized upgrade, compare actual revision, module status, discovery, safe read-only behavior, and audit against the baseline; separately validate authentication and approval through the operator's approved procedure. If acceptance fails, stop changes, preserve evidence, and follow the approved rollback: restore the compatible known-good binary and config, and restore the consistent database backup only if the operator accepts loss of state written since that backup. Restart as required and repeat the same safe verification. Never overwrite a live database or silently discard newer approvals/audit records; escalate if compatibility or recovery-point consequences are unknown.
