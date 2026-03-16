#!/usr/bin/env python3
from __future__ import annotations

"""
DAG CLI — Decision Augmented Graph client for AI agents.

Handles client-side AES-256-GCM encryption of decision titles and summaries,
then interacts with the on-chain DAG component via the Tari Wallet Daemon JSON-RPC API.
Maintains a local cache keyed by on-chain state_version to avoid redundant network calls.

Environment variables:
    DAG_KEY              — hex-encoded 32-byte AES-256 key shared among the team
    DAG_COMPONENT        — ComponentAddress of the deployed DAG component
    DAG_TEMPLATE         — TemplateAddress of the deployed DAG template (for instantiation)
    DAG_CACHE_DIR        — cache directory (default: ~/.dag)
    WALLET_DAEMON_URL    — wallet daemon JSON-RPC URL (default: http://127.0.0.1:5100)
    WALLET_ACCOUNT       — account name or address to use for fees (default: uses default account)

Usage:
    dag_cli.py init                             # instantiate the DAG component from a deployed template
    dag_cli.py commit   --title "..." --summary "..." --category "..." [--tags t1,t2] [--rfc-link URL] [--supersedes ID]
    dag_cli.py query    [--category CAT] [--tag TAG]
    dag_cli.py search   --term "postgres"
    dag_cli.py get      --id ID
    dag_cli.py revoke   --id ID
    dag_cli.py context                          # dump all active decisions as markdown (for agent system prompts)
    dag_cli.py version                          # print on-chain state version
    dag_cli.py cache-clear                      # clear local cache

    Pass --no-cache to any read command to bypass the cache.
"""

import argparse
import base64
import json
import os
import sys
import time
from pathlib import Path

import cbor2
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ESMERALDA_NETWORK_ID = 0x26
XTR_RESOURCE = "resource_0101010101010101010101010101010101010101010101010101010101010101"


# ---------------------------------------------------------------------------
# Encryption helpers
# ---------------------------------------------------------------------------


def _get_key() -> bytes:
    hex_key = os.environ.get("DAG_KEY")
    if not hex_key:
        print("ERROR: DAG_KEY environment variable not set", file=sys.stderr)
        sys.exit(1)
    key = bytes.fromhex(hex_key)
    if len(key) != 32:
        print("ERROR: DAG_KEY must be 32 bytes (64 hex chars)", file=sys.stderr)
        sys.exit(1)
    return key


def encrypt(plaintext: str, key: bytes) -> bytes:
    """Encrypt plaintext with AES-256-GCM. Returns nonce||ciphertext (12 + N bytes)."""
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), None)
    return nonce + ct


def decrypt(blob: bytes, key: bytes) -> str:
    """Decrypt nonce||ciphertext produced by encrypt()."""
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode()


# ---------------------------------------------------------------------------
# CBOR encoding (matches tari_bor::encode)
# ---------------------------------------------------------------------------


def cbor_encode(value) -> bytes:
    """CBOR-encode a Python value, matching tari_bor serialization."""
    return cbor2.dumps(value)


def cbor_encode_hex(value) -> str:
    """CBOR-encode a value and return hex string (for InstructionArg::Literal)."""
    return cbor2.dumps(value).hex()


# ---------------------------------------------------------------------------
# Cache layer
# ---------------------------------------------------------------------------


def _cache_dir() -> Path:
    return Path(os.environ.get("DAG_CACHE_DIR", os.path.expanduser("~/.dag")))


def _cache_path() -> Path:
    component = os.environ.get("DAG_COMPONENT", "default")
    safe_name = component.replace("/", "_").replace(":", "_")
    return _cache_dir() / f"cache_{safe_name}.json"


CACHE_TTL_SECONDS = int(os.environ.get("DAG_CACHE_TTL", "5"))


def cache_read() -> dict | None:
    path = _cache_path()
    if not path.exists():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if age > CACHE_TTL_SECONDS:
            return None
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def cache_write(state_version: int, decisions: list[dict]):
    path = _cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "state_version": state_version,
        "component": os.environ.get("DAG_COMPONENT", ""),
        "decisions": decisions,
    }
    with open(path, "w") as f:
        json.dump(data, f)


def cache_clear():
    path = _cache_path()
    if path.exists():
        path.unlink()


# ---------------------------------------------------------------------------
# Wallet Daemon JSON-RPC client
# ---------------------------------------------------------------------------


def _wallet_url() -> str:
    base = os.environ.get("WALLET_DAEMON_URL", "http://127.0.0.1:5100")
    # Append /json_rpc path if not already present
    if not base.endswith("/json_rpc"):
        base = base.rstrip("/") + "/json_rpc"
    return base


_rpc_id = 0
_auth_token: str | None = None


def _get_auth_token() -> str:
    """Get or refresh the wallet daemon auth token."""
    global _auth_token
    if _auth_token:
        return _auth_token

    # Try to get token from env first
    env_token = os.environ.get("WALLET_DAEMON_TOKEN")
    if env_token:
        _auth_token = env_token
        return _auth_token

    # Auto-login with None credentials (no-auth mode)
    base = os.environ.get("WALLET_DAEMON_URL", "http://127.0.0.1:5100")
    url = base.rstrip("/") + "/json_rpc"
    payload = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "auth.request",
        "params": {
            "permissions": ["Admin"],
            "credentials": "None",
        },
    }
    resp = requests.post(url, json=payload, timeout=30)
    resp.raise_for_status()
    body = resp.json()
    if "error" in body and body["error"] is not None:
        print(f"Auth error: {json.dumps(body['error'], indent=2)}", file=sys.stderr)
        sys.exit(1)
    _auth_token = body["result"]["token"]
    return _auth_token


def _jrpc(method: str, params: dict | None = None) -> dict:
    """Send a JSON-RPC 2.0 request to the wallet daemon."""
    global _rpc_id
    _rpc_id += 1
    payload = {
        "jsonrpc": "2.0",
        "id": _rpc_id,
        "method": method,
        "params": params or {},
    }
    token = _get_auth_token()
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.post(_wallet_url(), json=payload, headers=headers, timeout=180)
    resp.raise_for_status()
    body = resp.json()
    if "error" in body and body["error"] is not None:
        print(f"JSON-RPC error: {json.dumps(body['error'], indent=2)}", file=sys.stderr)
        sys.exit(1)
    return body.get("result", {})


def _get_account() -> dict:
    """Get account info (component_address, owner_key_id)."""
    account_name = os.environ.get("WALLET_ACCOUNT")
    if account_name:
        result = _jrpc("accounts.get", {"name_or_address": account_name})
    else:
        result = _jrpc("accounts.get_default")
    return result["account"]


def _component() -> str:
    addr = os.environ.get("DAG_COMPONENT")
    if not addr:
        print("ERROR: DAG_COMPONENT environment variable not set", file=sys.stderr)
        sys.exit(1)
    return addr


# ---------------------------------------------------------------------------
# Transaction building & submission
# ---------------------------------------------------------------------------


def _make_literal_arg(value) -> dict:
    """Create an InstructionArg::Literal from a Python value."""
    return {"Literal": cbor_encode_hex(value)}


def _make_workspace_arg(name: str) -> dict:
    """Create an InstructionArg::Workspace reference."""
    return {"Workspace": cbor_encode_hex(name)}


def _make_call_method_instruction(component_addr: str, method: str, args: list) -> dict:
    """Build a CallMethod instruction."""
    return {
        "CallMethod": {
            "call": {"Address": component_addr},
            "method": method,
            "args": [_make_literal_arg(a) for a in args],
        }
    }


def _make_call_function_instruction(
    template_addr: str, function: str, args: list
) -> dict:
    """Build a CallFunction instruction."""
    return {
        "CallFunction": {
            "address": template_addr,
            "function": function,
            "args": [_make_literal_arg(a) for a in args],
        }
    }


def _make_fee_instruction(account_addr: str, max_fee: int) -> list[dict]:
    """Build fee payment instructions: call 'pay_fee' on the account."""
    return [
        {
            "CallMethod": {
                "call": {"Address": account_addr},
                "method": "pay_fee",
                "args": [_make_literal_arg(max_fee)],
            }
        }
    ]


def _build_unsigned_tx(
    fee_instructions: list[dict],
    instructions: list[dict],
    network: int = ESMERALDA_NETWORK_ID,
) -> dict:
    """Build an UnsignedTransaction V1 envelope."""
    return {
        "V1": {
            "network": network,
            "fee_instructions": fee_instructions,
            "instructions": instructions,
            "inputs": [],
            "min_epoch": None,
            "max_epoch": None,
            "is_seal_signer_authorized": True,
            "dry_run": False,
        }
    }


def submit_and_wait(
    instructions: list[dict],
    max_fee: int = 5000,
    timeout_secs: int = 120,
) -> dict:
    """Submit a transaction and wait for the result. Returns the FinalizeResult."""
    account = _get_account()
    account_addr = account["component_address"]
    key_id = account["owner_key_id"]

    fee_instrs = _make_fee_instruction(account_addr, max_fee)
    tx = _build_unsigned_tx(fee_instrs, instructions)

    submit_resp = _jrpc(
        "transactions.submit",
        {
            "transaction": tx,
            "seal_signer": key_id,
            "other_signers": [],
            "detect_inputs": True,
            "detect_inputs_use_unversioned": True,
            "lock_ids": [],
        },
    )

    tx_id = submit_resp["transaction_id"]

    wait_resp = _jrpc(
        "transactions.wait_result",
        {
            "transaction_id": tx_id,
            "timeout_secs": timeout_secs,
        },
    )

    if wait_resp.get("timed_out"):
        print(f"ERROR: Transaction {tx_id} timed out", file=sys.stderr)
        sys.exit(1)

    result = wait_resp.get("result")
    if result is None:
        print(f"ERROR: No result for transaction {tx_id}", file=sys.stderr)
        sys.exit(1)

    # Check for rejection
    tx_result = result.get("result", {})
    if "Reject" in tx_result:
        print(f"ERROR: Transaction rejected: {tx_result['Reject']}", file=sys.stderr)
        sys.exit(1)
    if "AcceptFeeRejectRest" in tx_result:
        reason = tx_result["AcceptFeeRejectRest"]
        print(f"ERROR: Transaction failed (fee accepted): {reason}", file=sys.stderr)
        sys.exit(1)

    return result


def call_method(method: str, args: list) -> dict:
    """Call a method on the DAG component and return the FinalizeResult."""
    instr = _make_call_method_instruction(_component(), method, args)
    return submit_and_wait([instr])


def _unwrap_tagged(value):
    """Recursively unwrap Tari engine tagged values into plain Python objects.

    Tagged format examples:
        {"Integer": 42}      -> 42
        {"Text": "hello"}    -> "hello"
        {"Array": [...]}     -> list (or bytes if all ints 0-255)
        {"Map": [[k,v],...]} -> dict
        "Null"               -> None
        {"Bool": true}       -> True
    """
    if value is None or value == "Null":
        return None
    if not isinstance(value, dict):
        return value

    if "Integer" in value:
        return value["Integer"]
    if "Text" in value:
        return value["Text"]
    if "Bool" in value:
        return value["Bool"]
    if "Null" in value:
        return None
    if "Array" in value:
        items = [_unwrap_tagged(v) for v in value["Array"]]
        # If all items are small ints, treat as bytes
        if items and all(isinstance(x, int) and 0 <= x <= 255 for x in items):
            return (
                items  # Keep as list of ints (will be converted to bytes when needed)
            )
        return items
    if "Map" in value:
        result = {}
        for pair in value["Map"]:
            k = _unwrap_tagged(pair[0])
            v = _unwrap_tagged(pair[1])
            result[k] = v
        return result
    if "Some" in value:
        return _unwrap_tagged(value["Some"])
    if "None" in value:
        return None
    if "Bytes" in value:
        return bytes(value["Bytes"]).hex()

    return value


def _extract_value(exec_result: dict):
    """Extract the actual value from an execution result entry."""
    indexed = exec_result.get("indexed", {})
    value = indexed.get("value", exec_result)
    return _unwrap_tagged(value)


def call_read_method(method: str, args: list):
    """Call a read-only method and extract the return value from execution_results."""
    result = call_method(method, args)
    exec_results = result.get("execution_results", [])
    if exec_results:
        return _extract_value(exec_results[-1])
    return None


# ---------------------------------------------------------------------------
# Decryption
# ---------------------------------------------------------------------------


def _decrypt_decision(d: dict, key: bytes) -> dict:
    """Decrypt a decision dict returned from the chain."""
    try:
        title = decrypt(bytes(d["encrypted_title"]), key)
    except Exception:
        title = "<decryption failed>"
    try:
        summary = decrypt(bytes(d["encrypted_summary"]), key)
    except Exception:
        summary = "<decryption failed>"

    return {
        "id": d["id"],
        "title": title,
        "summary": summary,
        "rfc_link": d.get("rfc_link", ""),
        "category": d["category"],
        "tags": d["tags"],
        "author": d.get("author", ""),
        "supersedes": d.get("supersedes"),
        "status": ["active", "superseded", "revoked"][d["status"]],
    }


# ---------------------------------------------------------------------------
# Cached reads
# ---------------------------------------------------------------------------


def _get_state_version() -> int:
    """Cheap on-chain call that returns the monotonic state version."""
    value = call_read_method("get_state_version", [])
    return int(value) if value is not None else 0


def _fetch_and_cache_all(key: bytes) -> list[dict]:
    """Fetch all active decisions from chain, decrypt, cache, and return."""
    chain_decisions = call_read_method("query_all", [])
    if chain_decisions is None:
        chain_decisions = []
    if isinstance(chain_decisions, dict):
        chain_decisions = [chain_decisions]
    decrypted = [_decrypt_decision(d, key) for d in chain_decisions]
    version = _get_state_version()
    cache_write(version, decrypted)
    return decrypted


def get_all_decisions(key: bytes, use_cache: bool = True) -> list[dict]:
    """Return all active decisions, using cache when possible."""
    if use_cache:
        cached = cache_read()
        if cached is not None:
            chain_version = _get_state_version()
            if cached["state_version"] == chain_version:
                return cached["decisions"]
    return _fetch_and_cache_all(key)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_publish(args):
    """Publish WASM template binary to the chain."""
    wasm_path = Path(args.wasm)
    if not wasm_path.exists():
        print(f"ERROR: WASM file not found: {wasm_path}", file=sys.stderr)
        sys.exit(1)

    wasm_bytes = wasm_path.read_bytes()
    wasm_b64 = base64.b64encode(wasm_bytes).decode()

    account = _get_account()
    account_addr = account["component_address"]

    result = _jrpc(
        "transactions.publish_template",
        {
            "binary": wasm_b64,
            "fee_account": {"ComponentAddress": account_addr},
            "max_fee": args.max_fee,
            "detect_inputs": True,
            "dry_run": False,
        },
    )

    tx_id = result.get("transaction_id")
    print(f"Template publish submitted. Transaction ID: {tx_id}", file=sys.stderr)

    # Wait for transaction result
    wait_result = _jrpc(
        "transactions.wait_result",
        {
            "transaction_id": tx_id,
            "timeout_secs": 120,
        },
    )

    finalize = wait_result.get("result", {})
    accept = finalize.get("result", {}).get("Accept", {})

    # Extract template address from events or up_substates
    template_addr = None

    # Try events first (most reliable)
    events = finalize.get("events", [])
    for event in events:
        sid = event.get("substate_id", "")
        if isinstance(sid, str) and sid.startswith("template_"):
            template_addr = sid
            break

    # Fallback: scan up_substates (list of [substate_id, value] pairs)
    if not template_addr:
        up_substates = accept.get("up_substates", [])
        for substate in up_substates:
            sid = substate[0] if isinstance(substate, list) and substate else None
            if isinstance(sid, str) and sid.startswith("template_"):
                template_addr = sid
                break

    if template_addr:
        # Strip the template_ prefix — the wallet daemon API expects raw hex
        raw_addr = template_addr.removeprefix("template_")
        print(json.dumps({"status": "published", "template_address": raw_addr}))
        print("\nSet this in your environment:", file=sys.stderr)
        print(f"  export DAG_TEMPLATE={raw_addr}", file=sys.stderr)
    else:
        # Dump full result for manual extraction
        print(
            json.dumps(
                {
                    "status": "published",
                    "transaction_id": tx_id,
                    "raw_result": wait_result,
                },
                indent=2,
            )
        )
        print(
            "\nTemplate published but address could not be auto-extracted.",
            file=sys.stderr,
        )
        print(
            "Check the transaction result above for the template address.",
            file=sys.stderr,
        )


def cmd_init(args):
    """Instantiate the DAG component from a deployed template."""
    template_addr = os.environ.get("DAG_TEMPLATE")
    if not template_addr:
        print("ERROR: DAG_TEMPLATE environment variable not set", file=sys.stderr)
        sys.exit(1)

    fee_mode = getattr(args, "fee_mode", "member-pays")
    public_fee = getattr(args, "public_fee", None)

    if fee_mode == "public":
        if public_fee is None:
            print("ERROR: --public-fee required for public fee mode", file=sys.stderr)
            sys.exit(1)
        instr = _make_call_function_instruction(template_addr, "new_public", [public_fee])
    else:
        mode_value = 0 if fee_mode == "org-pays" else 1  # 0=OrgPays, 1=MemberPays
        instr = _make_call_function_instruction(template_addr, "new", [mode_value])

    result = submit_and_wait([instr], max_fee=10000)

    # Extract the new component address from events (look for "std.component.created")
    accept = result.get("result", {}).get("Accept", {})
    component_addr = None

    events = result.get("events", [])
    for event in events:
        if event.get("topic") == "std.component.created":
            sid = event.get("substate_id", "")
            if isinstance(sid, str) and sid.startswith("component_"):
                component_addr = sid
                break

    # Fallback: scan up_substates for component_ entries that aren't the fee account
    if not component_addr:
        account = _get_account()
        fee_addr = account["component_address"]
        up_substates = accept.get("up_substates", [])
        for substate in up_substates:
            sid = substate[0] if isinstance(substate, list) and substate else None
            if (
                isinstance(sid, str)
                and sid.startswith("component_")
                and sid != fee_addr
            ):
                component_addr = sid
                break

    if component_addr:
        print(
            json.dumps({"status": "initialized", "component_address": component_addr})
        )
        print("\nSet this in your environment:", file=sys.stderr)
        print(f"  export DAG_COMPONENT={component_addr}", file=sys.stderr)
    else:
        print(json.dumps({"status": "initialized", "raw_result": result}))
        print(
            "\nComponent created but address could not be auto-extracted.",
            file=sys.stderr,
        )
        print(
            "Check the transaction result above for the component address.",
            file=sys.stderr,
        )


def cmd_commit(args):
    key = _get_key()
    enc_title = list(encrypt(args.title, key))
    enc_summary = list(encrypt(args.summary, key))
    tags = [t.strip() for t in args.tags.split(",")] if args.tags else []
    supersedes = int(args.supersedes) if args.supersedes else None

    call_args_list = [
        enc_title,
        enc_summary,
        args.rfc_link or "",
        args.category,
        tags,
        supersedes,
    ]
    result = call_method("commit_decision", call_args_list)

    exec_results = result.get("execution_results", [])
    decision_id = _extract_value(exec_results[-1]) if exec_results else None

    cache_clear()
    print(json.dumps({"status": "committed", "id": decision_id}))


def cmd_query(args):
    key = _get_key()
    use_cache = not args.no_cache
    all_decisions = get_all_decisions(key, use_cache)

    if args.category:
        decisions = [d for d in all_decisions if d["category"] == args.category]
    elif args.tag:
        decisions = [d for d in all_decisions if args.tag in d["tags"]]
    else:
        decisions = all_decisions

    print(json.dumps(decisions, indent=2))


def cmd_search(args):
    """Full-text search across decrypted decisions (uses cache)."""
    key = _get_key()
    use_cache = not args.no_cache
    all_decisions = get_all_decisions(key, use_cache)
    term = args.term.lower()

    matches = []
    for dec in all_decisions:
        if (
            term in dec["title"].lower()
            or term in dec["summary"].lower()
            or term in dec["category"].lower()
            or any(term in t.lower() for t in dec["tags"])
        ):
            matches.append(dec)

    print(json.dumps(matches, indent=2))


def cmd_get(args):
    key = _get_key()
    use_cache = not args.no_cache

    if use_cache:
        all_decisions = get_all_decisions(key, use_cache=True)
        for d in all_decisions:
            if d["id"] == int(args.id):
                print(json.dumps(d, indent=2))
                return

    # Not in cache — fetch directly
    raw = call_read_method("get_decision", [int(args.id)])
    dec = _decrypt_decision(raw, key)
    print(json.dumps(dec, indent=2))


def cmd_revoke(args):
    call_method("revoke_decision", [int(args.id)])
    cache_clear()
    print(json.dumps({"status": "revoked", "id": int(args.id)}))


def cmd_context(args):
    """Dump all active decisions as markdown for agent system prompts."""
    key = _get_key()
    use_cache = not args.no_cache
    decisions = get_all_decisions(key, use_cache)

    if not decisions:
        print("No active decisions in the DAG.")
        return

    lines = ["# Active DAG Decisions\n"]
    for d in decisions:
        lines.append(f"## [{d['id']}] {d['title']}")
        lines.append(f"**Category:** {d['category']}  ")
        if d["tags"]:
            lines.append(f"**Tags:** {', '.join(d['tags'])}  ")
        lines.append(f"\n{d['summary']}\n")
        if d["rfc_link"]:
            lines.append(f"RFC: {d['rfc_link']}  ")
        if d["supersedes"]:
            lines.append(f"_Supersedes decision #{d['supersedes']}_  ")
        lines.append("")

    print("\n".join(lines))


def cmd_version(args):
    version = _get_state_version()
    cached = cache_read()
    cache_status = "stale"
    if cached is not None and cached["state_version"] == version:
        cache_status = "fresh"
    print(
        json.dumps(
            {
                "state_version": version,
                "cache_status": cache_status,
            }
        )
    )


def cmd_cache_clear(args):
    cache_clear()
    print(json.dumps({"status": "cache_cleared"}))


# ---------------------------------------------------------------------------
# Membership management commands
# ---------------------------------------------------------------------------


def _validate_pubkey(hex_str: str) -> bytes:
    """Validate a hex pubkey is 32 bytes and return as bytes for CBOR encoding.

    RistrettoPublicKeyBytes is a fixed-size [u8; 32] wrapper that expects
    CBOR byte string encoding (major type 2), not a CBOR array of ints.
    """
    try:
        key_bytes = bytes.fromhex(hex_str)
    except ValueError:
        print("ERROR: pubkey must be valid hex", file=sys.stderr)
        sys.exit(1)
    if len(key_bytes) != 32:
        print("ERROR: pubkey must be 32 bytes (64 hex chars)", file=sys.stderr)
        sys.exit(1)
    return key_bytes


def cmd_add_member(args):
    pubkey_bytes = _validate_pubkey(args.pubkey)
    call_method("add_member", [pubkey_bytes])
    cache_clear()
    print(json.dumps({"status": "member_added", "pubkey": args.pubkey}))


def cmd_remove_member(args):
    pubkey_bytes = _validate_pubkey(args.pubkey)
    call_method("remove_member", [pubkey_bytes])
    cache_clear()
    print(json.dumps({"status": "member_removed", "pubkey": args.pubkey}))


def cmd_list_members(args):
    members_raw = call_read_method("list_members", [])
    if members_raw is None:
        members_raw = []
    # Convert byte lists to hex strings
    members_hex = [bytes(m).hex() if isinstance(m, list) else str(m) for m in members_raw]
    print(json.dumps(members_hex, indent=2))


def cmd_transfer_admin(args):
    pubkey_bytes = _validate_pubkey(args.pubkey)
    call_method("transfer_admin", [pubkey_bytes])
    cache_clear()
    print(json.dumps({"status": "admin_transferred", "new_admin": args.pubkey}))


def cmd_is_member(args):
    pubkey_bytes = _validate_pubkey(args.pubkey)
    result = call_read_method("is_member", [pubkey_bytes])
    print(json.dumps({"is_member": bool(result), "pubkey": args.pubkey}))


# ---------------------------------------------------------------------------
# Org vault commands
# ---------------------------------------------------------------------------


def cmd_deposit(args):
    """Withdraw XTR from user's account and deposit into the org vault."""
    account = _get_account()
    account_addr = account["component_address"]
    component_addr = _component()

    instructions = [
        # 1. Withdraw from user account → Bucket
        _make_call_method_instruction(account_addr, "withdraw", [XTR_RESOURCE, args.amount]),
        # 2. Put bucket on workspace
        {"PutLastInstructionOutputOnWorkspace": {"key": cbor_encode_hex("deposit_bucket")}},
        # 3. Call component.deposit with the workspace bucket
        {
            "CallMethod": {
                "call": {"Address": component_addr},
                "method": "deposit",
                "args": [_make_workspace_arg("deposit_bucket")],
            }
        },
    ]
    submit_and_wait(instructions)
    print(json.dumps({"status": "deposited", "amount": args.amount}))


def cmd_withdraw(args):
    """Withdraw XTR from the org vault and deposit into user's account."""
    account = _get_account()
    account_addr = account["component_address"]
    component_addr = _component()

    instructions = [
        # 1. Withdraw from org vault → Bucket
        _make_call_method_instruction(component_addr, "withdraw", [args.amount]),
        # 2. Put bucket on workspace
        {"PutLastInstructionOutputOnWorkspace": {"key": cbor_encode_hex("withdrawn")}},
        # 3. Deposit into user's account
        {
            "CallMethod": {
                "call": {"Address": account_addr},
                "method": "deposit",
                "args": [_make_workspace_arg("withdrawn")],
            }
        },
    ]
    submit_and_wait(instructions)
    print(json.dumps({"status": "withdrawn", "amount": args.amount}))


def cmd_balance(args):
    balance = call_read_method("get_org_balance", [])
    print(json.dumps({"balance": balance}))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _build_parser():
    parser = argparse.ArgumentParser(description="DAG — Decision Augmented Graph CLI")
    parser.add_argument(
        "--no-cache",
        action="store_true",
        default=False,
        help="Bypass local cache for read operations",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # publish
    p_publish = sub.add_parser(
        "publish", help="Publish WASM template binary to the chain"
    )
    p_publish.add_argument("--wasm", required=True, help="Path to compiled WASM binary")
    p_publish.add_argument(
        "--max-fee", type=int, default=1_000_000, help="Max fee (default: 1000000)"
    )

    # init
    p_init = sub.add_parser("init", help="Instantiate DAG component from deployed template")
    p_init.add_argument(
        "--fee-mode",
        choices=["member-pays", "org-pays", "public"],
        default="member-pays",
        help="Fee mode: member-pays (default), org-pays, or public",
    )
    p_init.add_argument(
        "--public-fee",
        type=int,
        default=None,
        help="Fixed fee amount for public mode (required with --fee-mode public)",
    )

    # commit
    p_commit = sub.add_parser("commit", help="Commit a new decision")
    p_commit.add_argument("--title", required=True)
    p_commit.add_argument("--summary", required=True)
    p_commit.add_argument("--category", required=True)
    p_commit.add_argument("--tags", default="")
    p_commit.add_argument("--rfc-link", default="")
    p_commit.add_argument("--supersedes", default=None)
    p_commit.add_argument("--no-cache", action="store_true", default=False)

    # query
    p_query = sub.add_parser("query", help="Query active decisions")
    p_query.add_argument("--category", default=None)
    p_query.add_argument("--tag", default=None)
    p_query.add_argument("--no-cache", action="store_true", default=False)

    # search
    p_search = sub.add_parser(
        "search", help="Full-text search across decrypted decisions"
    )
    p_search.add_argument("--term", required=True)
    p_search.add_argument("--no-cache", action="store_true", default=False)

    # get
    p_get = sub.add_parser("get", help="Get a single decision by ID")
    p_get.add_argument("--id", required=True)
    p_get.add_argument("--no-cache", action="store_true", default=False)

    # revoke
    p_revoke = sub.add_parser("revoke", help="Revoke a decision")
    p_revoke.add_argument("--id", required=True)

    # context
    p_context = sub.add_parser(
        "context", help="Dump active decisions as markdown for agent prompts"
    )
    p_context.add_argument("--no-cache", action="store_true", default=False)

    # version
    sub.add_parser("version", help="Show on-chain state version and cache status")

    # cache-clear
    sub.add_parser("cache-clear", help="Clear local cache")

    # --- Membership management ---
    p_add = sub.add_parser("add-member", help="Add an approved member by public key")
    p_add.add_argument("--pubkey", required=True, help="32-byte hex public key (64 hex chars)")

    p_rm = sub.add_parser("remove-member", help="Remove an approved member")
    p_rm.add_argument("--pubkey", required=True, help="32-byte hex public key (64 hex chars)")

    sub.add_parser("list-members", help="List all approved members")

    p_transfer = sub.add_parser("transfer-admin", help="Transfer admin role to another key")
    p_transfer.add_argument("--pubkey", required=True, help="32-byte hex public key of new admin")

    p_is_member = sub.add_parser("is-member", help="Check if a public key is an approved member")
    p_is_member.add_argument("--pubkey", required=True, help="32-byte hex public key (64 hex chars)")

    # --- Org vault management ---
    p_deposit = sub.add_parser("deposit", help="Deposit XTR into the org vault (admin only)")
    p_deposit.add_argument("--amount", type=int, required=True, help="Amount of XTR to deposit")

    p_withdraw = sub.add_parser("withdraw", help="Withdraw XTR from the org vault (admin only)")
    p_withdraw.add_argument("--amount", type=int, required=True, help="Amount of XTR to withdraw")

    sub.add_parser("balance", help="Show org vault balance (admin only)")

    return parser


def main():
    parser = _build_parser()
    args = parser.parse_args()
    dispatch = {
        "publish": cmd_publish,
        "init": cmd_init,
        "commit": cmd_commit,
        "query": cmd_query,
        "search": cmd_search,
        "get": cmd_get,
        "revoke": cmd_revoke,
        "context": cmd_context,
        "version": cmd_version,
        "cache-clear": cmd_cache_clear,
        "add-member": cmd_add_member,
        "remove-member": cmd_remove_member,
        "list-members": cmd_list_members,
        "transfer-admin": cmd_transfer_admin,
        "is-member": cmd_is_member,
        "deposit": cmd_deposit,
        "withdraw": cmd_withdraw,
        "balance": cmd_balance,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
