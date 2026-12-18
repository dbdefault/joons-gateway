# ADR-001: Gateway Core Selection (Option B: Native Rust `rmcp` Control Plane)

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decision Makers:** JOONS 3.0 Architecture / Owner
- **Supersedes:** Design v0.2 Section 4 open choice (Option A `agentgateway` vs Option B `rmcp`)

## Context

JOONS Gateway 261218 must aggregate multiple verified MCP modules behind a single endpoint, enforce per-client authorization, support zero-code module registration and hot-swap, and gate destructive tool calls behind **asynchronous, single-use, argument-bound user password approvals** (bound to requesting client, tool name, target host, canonicalized arguments, module build revision/hash, 120s TTL, single execution).

Design v0.2 Section 4 defined the decisive criterion:
> If attaching JOONS user approval requires building and operating an additional external proxy/adapter server, adopt Option B (`rmcp`-based Rust control layer) and do not maintain two gateway cores.

## Official Source Verification of Option A (`agentgateway` v1.8.x)

Direct verification against the official `agentgateway/agentgateway` source repository and v1.8 documentation confirmed three structural constraints:

1. **`mcpAuthorization` cannot inspect tool arguments:**
   - Source: `crates/agentgateway/src/mcp/rbac.rs`, official docs `documentation/configuration/security/mcp-authz/`, and GitHub Issue `#3092`.
   - `mcp.tool.arguments` is not populated during `mcpAuthorization` evaluation (`has(mcp.tool.arguments)` evaluates to `false`). Authorization rules are limited to identity and tool/target names (`mcp.tool.name`, `mcp.tool.target`).
2. **In-process CEL `mcpGuardrails` (`kind: expression`) is stateless:**
   - Source: official docs `documentation/mcp/guardrails/about/`.
   - While CEL guardrails can read `mcp.params.arguments`, they cannot perform stateful SQLite ticket lookups, send push notifications (`ntfy`), verify owner approval, or issue asynchronous approval tickets.
3. **Remote `mcpGuardrails` (`kind: remote`, `ExtMCP` gRPC) requires a separate external server AND cannot short-circuit with a normal JSON-RPC result:**
   - Source: `crates/protos/proto/ext_mcp.proto` and GitHub Issue `#3003` (*"ExtMcp: synthesized successful McpRequestResult for idempotent replay"*).
   - `ExtMcp::CheckRequest` returns `McpRequestResult { oneof result { Pass, bytes mutated, AuthorizationError error } }`.
   - Adopting `ExtMCP` requires developing and operating a separate stateful gRPC policy/approval server alongside `agentgateway`—directly violating Design v0.2 Section 4's criterion—and cannot return a non-error JSON-RPC async approval ticket without abusing `AuthorizationError`.
   - Additionally, route-level HTTP `authorization` returns HTTP `403` rather than an MCP tool result, and `agentgateway` has prior stateful-session guardrail boundary history (`GHSA-7hv4-jgp9-mgx2`, fixed in `>1.6.0`).

## Decision

Adopt **Option B** immediately without a separate comparison PoC:

- **Protocol & Transport:** Official Rust MCP SDK `rmcp =3.16.0` (stdio server, Streamable HTTP server, child-process stdio client).
- **HTTP & Middleware:** `axum` + `tower` + `Tokio` (behind `Caddy` for HTTPS and Blue-Green cutover).
- **Authorization:** `cedar-policy` (in-process declarative policy engine).
- **Configuration & Hot Reload:** `serde` + `TOML` + `notify` + `arc-swap`.
- **State & Audit:** `SQLite` (WAL mode, compatible with `Litestream` backup/replication).
- **Async User Approval:** Non-blocking ticket issuance (immediate return of approval ticket ID; no 120s held HTTP connections), bound to `(client_id, tool_name, target, args_sha256, module_revision)`, 120s TTL, single-use consumption, `ntfy` self-hosted notification hook, and owner password verification via a trusted service.
- **OAuth:** Delegate cryptography, token issuance, and OAuth flows to verified upstream libraries or an external Authorization Server (e.g., Ory Hydra / standard JWKS + OAuth metadata boundary); never hand-roll token or crypto algorithms.

## Consequences

- Single Rust binary (`joons-gateway`) with full control over asynchronous approval tickets, argument binding, module hot-swap, and local recovery CLI.
- Zero Rust source edits required to register new standard JOONS 3.0 or upstream stdio MCP modules (config/manifest driven).
- No separate `ExtMCP` gRPC sidecar to deploy, secure, or synchronize.
