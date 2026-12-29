# QA Vault Rust

Production-like Rust password vault CLI with embedded SHA-256 password hashing, session cookies, and an optional local HTTP API (`--serve` or `PORT`).

## Commands

- `qa-vault register <email> <password>`
- `qa-vault login <email> <password>`
- `qa-vault notes`
- `PORT=8080 qa-vault --serve`

## Status job

The task adds a status command reporting vault lock state.
