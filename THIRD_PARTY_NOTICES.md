# Third-Party Notices and License Obligations

JOONS Gateway 261218 (`joons-gateway`) is licensed under the MIT License (see `LICENSE`).
This distribution links against upstream open-source crates with their own license terms, including the following copyleft / notice-bearing components:

## `webauthn-rs` (v0.6.3) and `webauthn-rs-core` / `webauthn-rs-proto`
- **License:** Mozilla Public License 2.0 (MPL-2.0)
- **Upstream Repository:** https://github.com/kanidm/webauthn-rs
- **Distribution Notice:**
  - `webauthn-rs` is used unmodified as an upstream crate dependency from crates.io.
  - Under MPL-2.0 (Sections 3.1 and 3.2), any binary distribution of `joons-gateway` must inform recipients where to obtain the corresponding source code of MPL-2.0-covered files (the unmodified upstream `webauthn-rs` repository and exact version pinned in `Cargo.lock`).
  - If any MPL-2.0-covered files are ever modified, those modified files must be made available under MPL-2.0.
  - The larger work (`joons-gateway` itself) remains licensed under the MIT License in accordance with MPL-2.0 Section 3.3.

## Other Upstream Dependencies
All remaining direct and transitive dependencies (including `rmcp` Apache-2.0, `cedar-policy` Apache-2.0, `axum`/`tokio`/`tower` MIT, `rusqlite` MIT, `jsonwebtoken` MIT) are pinned with cryptographic checksums in `Cargo.lock`.
