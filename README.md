# QA Vault Rust

Production-like Rust password vault CLI with embedded SHA-256 password hashing, session cookies, and an optional local HTTP API (`--serve` or `PORT`).

## Commands

- `qa-vault register <email> <password>`
- `qa-vault login <email> <password>`
- `qa-vault notes`
- `qa-vault status` or `qa-vault --status` — print whether the vault is locked and the number of stored users and notes
- `PORT=8080 qa-vault --serve`

Example `qa-vault status` output:

```
locked: true
users: 0
notes: 0
```
