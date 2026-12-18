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

