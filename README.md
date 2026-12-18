# JOONS Gateway 261218 (`joons-gateway`)

JOONS 3.0 MCP Gateway — a generic, open-source Rust control plane built on the official `rmcp =3.16.0` SDK.

## Capabilities

- **Zero-code module registration:** Connect verified JOONS 3.0 modules and upstream stdio MCP servers via TOML configuration without modifying Gateway Rust code.
- **Fault isolation & hot-reload:** File-watching (`notify`) and lock-free snapshot swaps (`arc-swap`) isolate individual module failures and support zero-downtime module updates.
- **Declarative authorization:** `cedar-policy` per-client access control.
- **Asynchronous passkey approval:** High-risk calls return an approval ticket immediately (no 120-second held HTTP connections). Approvals are bound to client ID, tool name, target, canonical argument SHA-256, and module revision, with a 120-second TTL and single-use execution.
- **Minimal management surface:** Exposes exactly 7 `gateway.*` MCP tools (`gateway.info`, `gateway.clients`, `gateway.modules`, `gateway.audit`, `gateway.allow_callback`, `gateway.revoke`, `gateway.register`), optional `menu.list`/`menu.get`/`menu.call` compatibility mode, and no `menu.search`.
- **Local recovery CLI:** Server-local administrative CLI operates directly against the SQLite state store even if OAuth or HTTP is unavailable.

## Architecture Decisions

See [docs/ADR-001-gateway-core.md](docs/ADR-001-gateway-core.md) and [docs/ADR-002-oauth-and-passkey.md](docs/ADR-002-oauth-and-passkey.md) for the official source evaluation of `agentgateway` and selection of the native `rmcp` architecture.

## Quick Start

```bash
# Run local recovery CLI
joons-gateway --config config/gateway.example.toml admin info

# Run MCP server over stdio (JOONS 3.0 standard)
joons-gateway --config config/gateway.example.toml serve

# Run HTTP Streamable MCP + async approval web endpoint
joons-gateway --config config/gateway.example.toml serve-http --listen 127.0.0.1:8780
```

## License

MIT — see [LICENSE](LICENSE).

Third-party license notices (including MPL-2.0 obligations for `webauthn-rs`) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).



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
