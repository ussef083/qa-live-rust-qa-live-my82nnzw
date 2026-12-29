# QA Vault Rust

Production-like Rust password vault CLI with embedded SHA-256 password hashing, session cookies, and an optional local HTTP API (`--serve` or `PORT`).

## Commands

- `qa-vault register <email> <password>`
- `qa-vault login <email> <password>`
- `qa-vault notes`
- `qa-vault status` / `qa-vault --status` — prints whether the vault is locked and the stored user/note counts (`locked`, `users`, `notes`)
- `PORT=8080 qa-vault --serve`
