# ADR-002: OAuth 2.1 Authorization Server Boundary & WebAuthn Passkey Architecture

- **Status:** Accepted
- **Date:** 2026-12-18
- **Decision Makers:** JOONS 3.0 Architecture / Owner

## 1. Separation of Responsibilities (Resource Server vs Authorization Server)

`joons-gateway` acts strictly as an **OAuth 2.1 Protected Resource Server** and **MCP Control Plane**. It NEVER implements custom cryptographic signing, token minting, or OAuth Authorization Server flows.

| Capability | Owner | Current Status in `joons-gateway` |
|---|---|---|
| `/.well-known/oauth-protected-resource` (RFC 9728) | `joons-gateway` | Implemented (`src/http.rs`) |
| Bearer JWT signature, `iss`, `aud`, `exp`, `kid` JWKS verification | `joons-gateway` (`jsonwebtoken` crate) | Implemented (`src/auth.rs`, `src/http.rs`) |
| Dynamic Client Registration (DCR, RFC 7591) | External OAuth 2.1 Authorization Server | **Delegated (not implemented in Gateway)** |
| PKCE `S256` challenge/verifier enforcement | External OAuth 2.1 Authorization Server | **Delegated (not implemented in Gateway)** |
| Interactive user consent screen & callback allowlist | External OAuth 2.1 Authorization Server + `gateway.allow_callback` | **Delegated (requires external AS + login/consent app)** |
| Access/Refresh token issuance, rotation, and revocation | External OAuth 2.1 Authorization Server + `gateway.revoke` | **Delegated (Gateway enforces local client revocation immediately on every call)** |
| Existing AI callback compatibility (Gemini, Claude, ChatGPT) | External OAuth 2.1 Authorization Server | **Pending external AS deployment & live E2E verification** |

### Selected External Authorization Server: Ory Hydra (v2.x)

- **Rationale:** Open-source (Apache-2.0), battle-tested OAuth 2.1 / OIDC server supporting RFC 7591 DCR, mandatory PKCE `S256`, JWKS endpoint, token introspection/revocation, and custom login/consent UI without locking into a SaaS vendor.
- **Integration Pattern:**
  1. Deploy Ory Hydra behind `Caddy` on an auth origin (e.g., `https://auth.example.invalid`).
  2. Configure `[oauth]` in `joons-gateway` TOML with `issuer`, `audience`, and `jwks_uri`.
  3. Clients discover the Authorization Server via `GET /.well-known/oauth-protected-resource` on `joons-gateway`.
  4. `joons-gateway` verifies incoming Bearer JWTs via `jwks_uri` and maps `client_id` / `sub` into Cedar authorization and SQLite audit logs.
  5. **Localhost Guard:** When `[oauth]` is empty (development mode), `joons-gateway serve-http` refuses to bind to any non-loopback address or external `public_base_url`.

## 2. WebAuthn / FIDO2 Passkey Approval Boundary

- **Library:** Upstream `webauthn-rs = "0.5"` (FIDO2/WebAuthn server-side verification, backed by `openssl` vendored static build to avoid system OpenSSL dependency). No custom WebAuthn cryptography.
- **Owner-Gated Initial Registration:**
  - `/passkey/register/start` and `/passkey/register/finish` require a valid `X-JOONS-Owner-Token` header verified in constant time against `gateway.owner_token_sha256` (or `JOONS_OWNER_TOKEN_SHA256` env var). Unauthenticated passkey enrollment is rejected and audited.
- **Asynchronous 7-Dimension Bound Approval Tickets:**
  - High-risk tools immediately return `{ status: "approval_pending", ticket_id, expires_at, approval_url }` without holding the HTTP connection for 120 seconds.
  - Each ticket is bound to `(client_id, owner_id, tool_name, target, canonical_args_sha256, module_revision, policy_revision)`.
  - Consumed atomically at most once in SQLite (`status = 'approved' -> 'consumed'`). Policy changes, client revocations, and module revision changes invalidate prior tickets.
- **Remaining Production Work for Passkey UX:**
  - Server-side WebAuthn challenge/finish endpoints are implemented and tested; browser/mobile frontend HTML page for `navigator.credentials.create/get` and real hardware authenticator E2E test over HTTPS (`Caddy`) remain as pre-cutover work.

## 3. Secret Hygiene

- Plaintext admin tokens are NEVER stored in TOML config files; only SHA-256 digests (`owner_token_sha256` or `JOONS_OWNER_TOKEN_SHA256`) are configured.
- External Streamable HTTP MCP authentication headers are configured via `[modules.header_envs]` (mapping header name -> environment variable name) so raw tokens never appear in TOML, logs, or Git repositories.

## 4. Uniform-Admin Policy for Owner-Approved AI Clients (Owner Decision, 2026-12-18)

- All AI clients explicitly approved by the owner (e.g., GPT, Gemini, Muse, Copilot, AWS Quick, and future approved clients) receive the identical Gateway `admin` role and `mcp:admin` scope with no tiered tool access differentiation.
- Unapproved, unregistered, revoked, or authentication-failed clients are strictly rejected (no admin default).
- Individual caller identity (`issuer`, `subject`, `client_id`) is strictly separated on every HTTP request (`sub` is never substituted for `client_id`), bound to MCP sessions (`Mcp-Session-Id`), bound to single-use approval tickets, enforced on per-client revocation, and recorded distinctly in SQLite `audit_log`.
- High-risk operations (`approval-required`) continue to require single-use owner passkey approval regardless of the `admin` role.

## Approval identity boundary

The approval digest covers a structured object containing issuer, subject and arguments. Client ID and owner ID remain separate required bindings. Tickets generated with the previous digest require fresh approval. A new session under another subject cannot consume a ticket for the same client. The local-admin identity is reserved for local use.
