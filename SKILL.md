# DAG — Decision Augmented Graph

## Description

Query and commit team decisions stored on the Tari Ootle blockchain. The DAG is an encrypted, multi-user decision log that agents consult before planning or implementing work. Decisions are encrypted client-side with a shared team AES-256-GCM key. The component supports membership management and three fee modes.

## When to use this skill

**Always check the DAG before:**
- Starting any new implementation task
- Making architectural or infrastructure choices
- Choosing a database, framework, library, or service
- Planning a migration or refactor
- Writing code that touches areas with known upcoming changes

**Commit to the DAG when:**
- A decision has been finalized during a planning session
- The user explicitly says to record/commit/log a decision
- An architectural choice is made that other agents or team members should know about
- A prior decision is being revised or revoked

**Trigger phrases:**
- "check the DAG", "what decisions exist", "any decisions about X"
- "commit this decision", "record this decision", "log this to the DAG"
- "revoke decision", "supersede decision"
- "what's the current plan for X"
- "plan", "planning", "let's plan", "make a plan", "planning session"
- "what should we consider", "before we start"
- "add member", "remove member", "list members", "transfer admin"

## Prerequisites

The following environment variables must be set:
- `DAG_KEY` — hex-encoded 32-byte AES-256 key (64 hex chars), shared among the team
- `DAG_COMPONENT` — ComponentAddress of the deployed DAG component
- `WALLET_DAEMON_URL` — wallet daemon JSON-RPC URL (default: `http://127.0.0.1:5100`)
- `WALLET_ACCOUNT` — (optional) account name; uses default account if not set

For initial deployment only:
- `DAG_TEMPLATE` — TemplateAddress (raw hex, no `template_` prefix) of the deployed DAG template

The CLI is located at: `cli/dag_cli.py` (relative to this repo root).
The CLI talks directly to the Tari Wallet Daemon JSON-RPC API (no tari-cli needed).

## Fee modes

The component supports three fee modes, chosen at instantiation:

- **member-pays** (default) — only approved members can read/write; each member pays their own transaction fees
- **org-pays** — only approved members can read/write; an org vault pays transaction fees on behalf of members
- **public** — anyone can read/write decisions by paying a fixed fee per commit

## Commands

### Deployment

#### Publish a new template

```bash
python3 cli/dag_cli.py publish --wasm path/to/ootle_dag.wasm
```

Returns the template address (raw hex). Set it as `DAG_TEMPLATE`.

#### Instantiate a component

```bash
# Member-pays mode (default)
python3 cli/dag_cli.py init --fee-mode member-pays

# Org-pays mode (org vault covers fees)
python3 cli/dag_cli.py init --fee-mode org-pays

# Public mode (anyone can commit by paying a fixed fee)
python3 cli/dag_cli.py init --fee-mode public --public-fee 100
```

Returns the component address. Set it as `DAG_COMPONENT`.

### Membership management

The admin (whoever instantiated the component) can manage members. Admin is always implicitly a member.

```bash
# Add a member by their 32-byte hex public key
python3 cli/dag_cli.py add-member --pubkey <64-hex-chars>

# Remove a member
python3 cli/dag_cli.py remove-member --pubkey <64-hex-chars>

# List all approved members
python3 cli/dag_cli.py list-members

# Check if a key is a member
python3 cli/dag_cli.py is-member --pubkey <64-hex-chars>

# Transfer admin role to another key
python3 cli/dag_cli.py transfer-admin --pubkey <64-hex-chars>
```

### Org vault management (org-pays mode only)

```bash
# Deposit XTR into the org vault (admin only)
python3 cli/dag_cli.py deposit --amount 10000

# Withdraw XTR from the org vault (admin only)
python3 cli/dag_cli.py withdraw --amount 5000

# Check org vault balance (admin only)
python3 cli/dag_cli.py balance
```

### Check decisions before working

Before starting implementation, always run:

```bash
python3 cli/dag_cli.py context
```

This returns all active decisions as markdown. Read it carefully and factor any relevant decisions into your plan.

### Conflict detection

After fetching decisions, **always scan for conflicts** before proceeding. Compare every pair of active decisions and report any that contradict, overlap, or create ambiguity. Specifically check for:

1. **Direct contradictions** — two decisions prescribe opposite approaches (e.g., "Use PostgreSQL" vs "Use MongoDB")
2. **Overlapping scope** — decisions in the same category/tags that give different guidance for the same area without one superseding the other
3. **Deadline conflicts** — incompatible timelines (e.g., "Complete migration by March" vs "Start migration in Q3")
4. **Dependency conflicts** — one decision depends on something another decision revokes or changes
5. **Stale supersessions** — a decision that supersedes another, but the superseded decision is still marked active (data inconsistency)

**When conflicts are found**, report them to the user before doing any work:

```
⚠ CONFLICT DETECTED between decisions:
  [#3] "Use Redis for caching" (infrastructure)
  [#7] "Eliminate all in-memory caches" (architecture)
  Conflict: #7 would remove Redis, but #3 mandates it.
  Recommendation: Supersede or revoke one of these decisions before proceeding.
```

If no conflicts are found, proceed normally. Do not skip conflict detection — silent contradictions in the DAG lead to wasted work.

### Search for specific decisions

```bash
python3 cli/dag_cli.py search --term "postgres"
python3 cli/dag_cli.py search --term "authentication"
```

Returns JSON array of matching decisions. Searches across titles, summaries, categories, and tags.

### Query by category or tag

```bash
python3 cli/dag_cli.py query --category "infrastructure"
python3 cli/dag_cli.py query --tag "database"
python3 cli/dag_cli.py query  # all active decisions as JSON
```

### Get a specific decision

```bash
python3 cli/dag_cli.py get --id 3
```

### Commit a new decision

Only commit when the user has finalized a decision. Include a clear title, concise summary, appropriate category, and relevant tags.

```bash
python3 cli/dag_cli.py commit \
  --title "Switch to PostgreSQL" \
  --summary "Migrate from MongoDB to PostgreSQL by Q2. All new services must use PostgreSQL immediately. Existing MongoDB services will be migrated incrementally." \
  --category "infrastructure" \
  --tags "database,migration,postgres" \
  --rfc-link "https://rfcs.example.com/042"
```

### Supersede an existing decision

When a decision evolves or is replaced:

```bash
python3 cli/dag_cli.py commit \
  --title "Accelerate PostgreSQL migration" \
  --summary "Move deadline from Q2 to end of March. MongoDB read replicas causing consistency issues." \
  --category "infrastructure" \
  --tags "database,migration,postgres" \
  --supersedes 1
```

### Revoke a decision

```bash
python3 cli/dag_cli.py revoke --id 3
```

### Check state version / cache status

```bash
python3 cli/dag_cli.py version
```

### Clear local cache

```bash
python3 cli/dag_cli.py cache-clear
```

## Caching behavior

The CLI maintains a local cache at `~/.dag/` keyed by the on-chain `state_version` counter. Read operations (`query`, `search`, `context`, `get`) check the chain's state version first — if it matches the cache, no full fetch is needed. Write operations (`commit`, `revoke`, membership changes) automatically invalidate the cache.

Pass `--no-cache` to any read command to force a fresh fetch from the chain.

## Categories

Use consistent categories across the team. Suggested:
- `infrastructure` — databases, hosting, CI/CD, deployment
- `architecture` — system design, API patterns, service boundaries
- `security` — auth, encryption, access control, compliance
- `frontend` — UI framework, design system, client-side choices
- `process` — team workflow, code review, release process
- `integration` — third-party services, APIs, vendor choices

## Decision format guidelines

When committing decisions:
- **Title**: Short, imperative. "Switch to PostgreSQL", not "We decided to switch to PostgreSQL"
- **Summary**: 1-3 sentences. What, why, and any constraints or deadlines
- **Tags**: Lowercase, specific. Use the key nouns: `postgres`, `auth`, `redis`, `api-v2`
- **RFC link**: Optional. Link to full writeup if one exists

## Access control summary

| Role | Can read | Can write | Can manage members | Can manage vault |
|------|----------|-----------|-------------------|-----------------|
| Admin | Yes | Yes | Yes | Yes |
| Member | Yes | Yes | No | No |
| Non-member | No (except public mode) | No (except public mode) | No | No |

## Example workflow

```
User: "Build a new user service with MongoDB"

Agent thinking:
1. Check DAG first → python3 cli/dag_cli.py search --term "database"
2. Finds: "Switch to PostgreSQL by Q2"
3. Responds: "The DAG has an active decision (#1) to switch to PostgreSQL.
   I'll build the user service with PostgreSQL instead of MongoDB."
```

```
User: "Add Alice to the team"

Agent:
1. python3 cli/dag_cli.py add-member --pubkey <alice-pubkey-hex>
2. Confirms: "Alice has been added as an approved member."
```
