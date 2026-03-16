# Ootle DAG — Decision Augmented Graph

A team decision log that lives on the Tari Ootle blockchain. Decisions are encrypted client-side with AES-256-GCM before they hit the chain, so the on-chain data is opaque to anyone without the shared team key. The smart contract handles membership, access control, and three different fee payment models.

The idea is simple: before you start building something, check the DAG. If someone already decided "we're using PostgreSQL," you don't waste a week setting up MongoDB.

## How it works

The DAG is a WASM template deployed to Tari Ootle (L2). You instantiate a component from it, and that component holds your team's decisions. Each decision has an encrypted title and summary, plus plaintext category and tags for on-chain filtering.

The Python CLI (`cli/dag_cli.py`) talks to the Tari Wallet Daemon's JSON-RPC API. It handles encryption/decryption locally, builds transactions, and caches state to avoid redundant chain reads.

## Fee modes

You pick one when you instantiate the component:

- **member-pays** — Only approved members can read/write. Each person pays their own transaction fees.
- **org-pays** — Only approved members can read/write. An org vault (funded by the admin) covers transaction fees for everyone.
- **public** — Anyone can read/write by paying a fixed fee per commit. No membership required.

## Quick start

### Prerequisites

- Python 3.10+
- A running Tari Wallet Daemon
- Rust toolchain (for building the WASM template)

```bash
pip install -r cli/requirements.txt
```

### Environment variables

```bash
export DAG_KEY="<64-hex-char AES-256 key>"          # shared team encryption key
export DAG_COMPONENT="<component address>"            # your deployed component
export WALLET_DAEMON_URL="http://127.0.0.1:5100"     # wallet daemon RPC
export WALLET_ACCOUNT="default"                       # optional, uses default account
```

For initial deployment you'll also need:

```bash
export DAG_TEMPLATE="<template address hex>"          # raw hex, no template_ prefix
```

### Deploy

```bash
# Build the WASM template
cd template && cargo build --target wasm32-unknown-unknown --release

# Publish the template
python3 cli/dag_cli.py publish --wasm target/wasm32-unknown-unknown/release/ootle_dag.wasm

# Instantiate a component (pick your fee mode)
python3 cli/dag_cli.py init --fee-mode member-pays
python3 cli/dag_cli.py init --fee-mode org-pays
python3 cli/dag_cli.py init --fee-mode public --public-fee 100
```

### Read decisions

```bash
# Get all active decisions as markdown
python3 cli/dag_cli.py context

# Search across titles, summaries, categories, and tags
python3 cli/dag_cli.py search --term "database"

# Filter by category or tag
python3 cli/dag_cli.py query --category "infrastructure"
python3 cli/dag_cli.py query --tag "postgres"

# Get a specific decision
python3 cli/dag_cli.py get --id 3
```

### Write decisions

```bash
python3 cli/dag_cli.py commit \
  --title "Switch to PostgreSQL" \
  --summary "All new services use PostgreSQL. Existing MongoDB services migrated by Q2." \
  --category "infrastructure" \
  --tags "database,migration,postgres"

# Supersede an older decision
python3 cli/dag_cli.py commit \
  --title "Accelerate PostgreSQL migration" \
  --summary "Move deadline to end of March." \
  --category "infrastructure" \
  --tags "database,migration,postgres" \
  --supersedes 1

# Revoke a decision
python3 cli/dag_cli.py revoke --id 3
```

### Manage members

```bash
python3 cli/dag_cli.py add-member --pubkey <64-hex-chars>
python3 cli/dag_cli.py remove-member --pubkey <64-hex-chars>
python3 cli/dag_cli.py list-members
python3 cli/dag_cli.py is-member --pubkey <64-hex-chars>
python3 cli/dag_cli.py transfer-admin --pubkey <64-hex-chars>
```

### Org vault (org-pays mode)

```bash
python3 cli/dag_cli.py deposit --amount 10000
python3 cli/dag_cli.py withdraw --amount 5000
python3 cli/dag_cli.py balance
```

## Caching

The CLI caches decision state at `~/.dag/`, keyed by the on-chain `state_version` counter. Read commands check the version first and skip the full fetch if nothing changed. Write commands invalidate the cache automatically.

Use `--no-cache` on any read command to force a fresh fetch, or `cache-clear` to wipe the local cache entirely.

## Access control

| Role | Read | Write | Manage members | Manage vault |
|------|------|-------|----------------|--------------|
| Admin | Yes | Yes | Yes | Yes |
| Member | Yes | Yes | No | No |
| Non-member | No* | No* | No | No |

*In public mode, anyone can read and write by paying the set fee.

## Project structure

```
ootle-dag/
├── template/
│   ├── src/lib.rs          # The WASM smart contract
│   ├── tests/test.rs       # 24 on-chain integration tests
│   └── Cargo.toml
├── cli/
│   ├── dag_cli.py          # Python CLI (encryption, RPC, caching)
│   ├── test_dag_cli.py     # 71 CLI unit tests
│   └── requirements.txt
└── SKILL.md                # Claude Code skill definition
```

## Claude Code skill

This repo includes a Claude Code skill at `SKILL.md` (and `.claude/skills/dag/skill.md`). Point Claude at this repo and it'll know to check the DAG before starting work and commit decisions when you finalize them. The skill triggers on phrases like "check the DAG", "commit this decision", or "let's plan".

## Running tests

```bash
# Smart contract tests
cd template && cargo test

# CLI tests
cd cli && python3 -m pytest test_dag_cli.py -v
```

## Built with

- [Tari Ootle](https://github.com/tari-project/tari-ootle) v0.25.8 — L2 smart contract engine
- AES-256-GCM — client-side encryption via Python `cryptography` library
- CBOR — argument serialization for on-chain method calls
