# OAuth and owner password approval

Use an external authorization server with PKCE S256. Keep the gateway on loopback. Publish only the protected MCP endpoint and discovery. The owner service checks the existing password over HTTPS with rate limits and same-origin requests, then calls the private ticket approval endpoint with a separate high-entropy service credential. Never use the password as the service credential. Never forward the private header from a browser. A login alone grants no ticket approval. Legacy database column names are retained to preserve audit data.

## Approval identity boundary

The approval digest covers a structured object containing issuer, subject and arguments. Client ID and owner ID remain separate required bindings. Tickets generated with the previous digest require fresh approval. A new session under another subject cannot consume a ticket for the same client. The local-admin identity is reserved for local use.
