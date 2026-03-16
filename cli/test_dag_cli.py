"""Tests for the DAG CLI — encryption, caching, decryption, search, context formatting,
CBOR encoding, transaction building, and JSON-RPC interaction."""

from __future__ import annotations

import os
import tempfile

import cbor2
import pytest

# Set known env vars before importing dag_cli
TEST_KEY_HEX = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
os.environ["DAG_KEY"] = TEST_KEY_HEX
os.environ["DAG_COMPONENT"] = "component_test_address"
os.environ["WALLET_DAEMON_URL"] = "http://127.0.0.1:19999"  # won't be hit in unit tests

import dag_cli


# ---------------------------------------------------------------------------
# Encryption / Decryption
# ---------------------------------------------------------------------------


class TestEncryption:
    def test_roundtrip(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        plaintext = "Switch to PostgreSQL within 30 days"
        blob = dag_cli.encrypt(plaintext, key)
        assert dag_cli.decrypt(blob, key) == plaintext

    def test_nonce_prefix(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        blob = dag_cli.encrypt("hello", key)
        assert len(blob) > 12

    def test_different_nonces(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        blob1 = dag_cli.encrypt("same text", key)
        blob2 = dag_cli.encrypt("same text", key)
        assert blob1 != blob2

    def test_decrypt_wrong_key_fails(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        wrong_key = bytes(32)
        blob = dag_cli.encrypt("secret", key)
        with pytest.raises(Exception):
            dag_cli.decrypt(blob, wrong_key)

    def test_decrypt_truncated_blob_fails(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        blob = dag_cli.encrypt("secret", key)
        with pytest.raises(Exception):
            dag_cli.decrypt(blob[:10], key)

    def test_unicode_roundtrip(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        plaintext = "Entscheidung: Wechsel zu PostgreSQL"
        blob = dag_cli.encrypt(plaintext, key)
        assert dag_cli.decrypt(blob, key) == plaintext

    def test_empty_string_roundtrip(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        blob = dag_cli.encrypt("", key)
        assert dag_cli.decrypt(blob, key) == ""


# ---------------------------------------------------------------------------
# CBOR encoding
# ---------------------------------------------------------------------------


class TestCborEncoding:
    def test_encode_string(self):
        encoded = dag_cli.cbor_encode("hello")
        decoded = cbor2.loads(encoded)
        assert decoded == "hello"

    def test_encode_u64(self):
        encoded = dag_cli.cbor_encode(42)
        decoded = cbor2.loads(encoded)
        assert decoded == 42

    def test_encode_vec_u8(self):
        data = [1, 2, 3, 4, 5]
        encoded = dag_cli.cbor_encode(data)
        decoded = cbor2.loads(encoded)
        assert decoded == data

    def test_encode_none(self):
        encoded = dag_cli.cbor_encode(None)
        decoded = cbor2.loads(encoded)
        assert decoded is None

    def test_encode_list_of_strings(self):
        data = ["database", "migration"]
        encoded = dag_cli.cbor_encode(data)
        decoded = cbor2.loads(encoded)
        assert decoded == data

    def test_encode_hex_format(self):
        hex_str = dag_cli.cbor_encode_hex(42)
        # Should be valid hex
        assert all(c in "0123456789abcdef" for c in hex_str)
        # Should decode back
        decoded = cbor2.loads(bytes.fromhex(hex_str))
        assert decoded == 42


# ---------------------------------------------------------------------------
# Transaction building
# ---------------------------------------------------------------------------


class TestTransactionBuilding:
    def test_make_literal_arg(self):
        arg = dag_cli._make_literal_arg("hello")
        assert "Literal" in arg
        # The hex should decode to CBOR "hello"
        decoded = cbor2.loads(bytes.fromhex(arg["Literal"]))
        assert decoded == "hello"

    def test_make_literal_arg_int(self):
        arg = dag_cli._make_literal_arg(42)
        decoded = cbor2.loads(bytes.fromhex(arg["Literal"]))
        assert decoded == 42

    def test_make_literal_arg_none(self):
        arg = dag_cli._make_literal_arg(None)
        decoded = cbor2.loads(bytes.fromhex(arg["Literal"]))
        assert decoded is None

    def test_make_call_method_instruction(self):
        instr = dag_cli._make_call_method_instruction(
            "component_abc123", "query_all", []
        )
        assert "CallMethod" in instr
        cm = instr["CallMethod"]
        assert cm["call"] == {"Address": "component_abc123"}
        assert cm["method"] == "query_all"
        assert cm["args"] == []

    def test_make_call_method_with_args(self):
        instr = dag_cli._make_call_method_instruction(
            "component_abc",
            "commit_decision",
            [[1, 2, 3], [4, 5, 6], "https://rfc", "infra", ["db"], None],
        )
        cm = instr["CallMethod"]
        assert len(cm["args"]) == 6
        # First arg should be CBOR-encoded [1,2,3]
        decoded = cbor2.loads(bytes.fromhex(cm["args"][0]["Literal"]))
        assert decoded == [1, 2, 3]
        # Last arg should be None
        decoded = cbor2.loads(bytes.fromhex(cm["args"][5]["Literal"]))
        assert decoded is None

    def test_make_call_function_instruction(self):
        instr = dag_cli._make_call_function_instruction("template_abc123", "new", [])
        assert "CallFunction" in instr
        cf = instr["CallFunction"]
        assert cf["address"] == "template_abc123"
        assert cf["function"] == "new"
        assert cf["args"] == []

    def test_make_fee_instruction(self):
        instrs = dag_cli._make_fee_instruction("component_acc", 5000)
        assert len(instrs) == 1
        cm = instrs[0]["CallMethod"]
        assert cm["method"] == "pay_fee"
        decoded = cbor2.loads(bytes.fromhex(cm["args"][0]["Literal"]))
        assert decoded == 5000

    def test_build_unsigned_tx(self):
        fee = dag_cli._make_fee_instruction("acc", 1000)
        instr = [dag_cli._make_call_method_instruction("comp", "query_all", [])]
        tx = dag_cli._build_unsigned_tx(fee, instr)

        assert "V1" in tx
        v1 = tx["V1"]
        assert v1["network"] == dag_cli.ESMERALDA_NETWORK_ID
        assert len(v1["fee_instructions"]) == 1
        assert len(v1["instructions"]) == 1
        assert (
            v1["detect_inputs"] if "detect_inputs" in v1 else True
        )  # not in tx itself
        assert v1["is_seal_signer_authorized"] is True
        assert v1["dry_run"] is False


# ---------------------------------------------------------------------------
# Cache layer
# ---------------------------------------------------------------------------


class TestCache:
    def setup_method(self):
        self.tmpdir = tempfile.mkdtemp()
        os.environ["DAG_CACHE_DIR"] = self.tmpdir

    def teardown_method(self):
        import shutil

        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_cache_roundtrip(self):
        decisions = [
            {
                "id": 1,
                "title": "Use Postgres",
                "summary": "Switch DB",
                "category": "infra",
                "tags": ["db"],
                "rfc_link": "",
                "author": "",
                "supersedes": None,
                "status": "active",
            },
        ]
        dag_cli.cache_write(5, decisions)
        cached = dag_cli.cache_read()
        assert cached is not None
        assert cached["state_version"] == 5
        assert len(cached["decisions"]) == 1
        assert cached["decisions"][0]["title"] == "Use Postgres"

    def test_cache_read_missing(self):
        assert dag_cli.cache_read() is None

    def test_cache_clear(self):
        dag_cli.cache_write(1, [])
        assert dag_cli.cache_read() is not None
        dag_cli.cache_clear()
        assert dag_cli.cache_read() is None

    def test_cache_clear_nonexistent(self):
        dag_cli.cache_clear()

    def test_cache_corrupt_json(self):
        path = dag_cli._cache_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            f.write("not valid json{{{")
        assert dag_cli.cache_read() is None

    def test_cache_per_component(self):
        os.environ["DAG_COMPONENT"] = "component_a"
        dag_cli.cache_write(1, [{"id": 1}])

        os.environ["DAG_COMPONENT"] = "component_b"
        dag_cli.cache_write(2, [{"id": 2}, {"id": 3}])

        os.environ["DAG_COMPONENT"] = "component_a"
        cached_a = dag_cli.cache_read()
        assert cached_a["state_version"] == 1
        assert len(cached_a["decisions"]) == 1

        os.environ["DAG_COMPONENT"] = "component_b"
        cached_b = dag_cli.cache_read()
        assert cached_b["state_version"] == 2
        assert len(cached_b["decisions"]) == 2

        os.environ["DAG_COMPONENT"] = "component_test_address"


# ---------------------------------------------------------------------------
# Decision decryption
# ---------------------------------------------------------------------------


class TestDecryptDecision:
    def test_decrypt_decision(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        enc_title = list(dag_cli.encrypt("My Decision", key))
        enc_summary = list(dag_cli.encrypt("We decided X", key))

        raw = {
            "id": 42,
            "encrypted_title": enc_title,
            "encrypted_summary": enc_summary,
            "rfc_link": "https://rfcs.example.com/042",
            "category": "architecture",
            "tags": ["api", "rest"],
            "author": "abc123",
            "supersedes": None,
            "status": 0,
        }
        dec = dag_cli._decrypt_decision(raw, key)

        assert dec["id"] == 42
        assert dec["title"] == "My Decision"
        assert dec["summary"] == "We decided X"
        assert dec["rfc_link"] == "https://rfcs.example.com/042"
        assert dec["category"] == "architecture"
        assert dec["tags"] == ["api", "rest"]
        assert dec["status"] == "active"

    def test_decrypt_decision_superseded(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        raw = {
            "id": 1,
            "encrypted_title": list(dag_cli.encrypt("Old", key)),
            "encrypted_summary": list(dag_cli.encrypt("Outdated", key)),
            "rfc_link": "",
            "category": "infra",
            "tags": [],
            "author": "",
            "supersedes": None,
            "status": 1,
        }
        dec = dag_cli._decrypt_decision(raw, key)
        assert dec["status"] == "superseded"

    def test_decrypt_decision_revoked(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        raw = {
            "id": 1,
            "encrypted_title": list(dag_cli.encrypt("Gone", key)),
            "encrypted_summary": list(dag_cli.encrypt("Removed", key)),
            "rfc_link": "",
            "category": "infra",
            "tags": [],
            "author": "",
            "supersedes": None,
            "status": 2,
        }
        dec = dag_cli._decrypt_decision(raw, key)
        assert dec["status"] == "revoked"

    def test_decrypt_decision_bad_ciphertext(self):
        key = bytes.fromhex(TEST_KEY_HEX)
        raw = {
            "id": 1,
            "encrypted_title": [0, 1, 2, 3],
            "encrypted_summary": [4, 5, 6, 7],
            "rfc_link": "",
            "category": "test",
            "tags": [],
            "author": "",
            "supersedes": None,
            "status": 0,
        }
        dec = dag_cli._decrypt_decision(raw, key)
        assert dec["title"] == "<decryption failed>"
        assert dec["summary"] == "<decryption failed>"


# ---------------------------------------------------------------------------
# Search logic (unit test without chain)
# ---------------------------------------------------------------------------


class TestSearchLogic:
    def _make_decisions(self):
        return [
            {
                "id": 1,
                "title": "Switch to PostgreSQL",
                "summary": "Migrate from MongoDB to PostgreSQL by Q2",
                "category": "infrastructure",
                "tags": ["database", "migration"],
                "rfc_link": "",
                "author": "",
                "supersedes": None,
                "status": "active",
            },
            {
                "id": 2,
                "title": "OAuth2 provider",
                "summary": "Use Auth0 for all authentication",
                "category": "security",
                "tags": ["auth", "oauth"],
                "rfc_link": "",
                "author": "",
                "supersedes": None,
                "status": "active",
            },
            {
                "id": 3,
                "title": "Redis caching layer",
                "summary": "Add Redis for session and query caching",
                "category": "infrastructure",
                "tags": ["cache", "redis"],
                "rfc_link": "",
                "author": "",
                "supersedes": None,
                "status": "active",
            },
        ]

    def test_search_by_title(self):
        decisions = self._make_decisions()
        term = "postgresql"
        matches = [
            d
            for d in decisions
            if term in d["title"].lower()
            or term in d["summary"].lower()
            or term in d["category"].lower()
            or any(term in t.lower() for t in d["tags"])
        ]
        assert len(matches) == 1
        assert matches[0]["id"] == 1

    def test_search_by_summary(self):
        decisions = self._make_decisions()
        term = "mongodb"
        matches = [
            d
            for d in decisions
            if term in d["title"].lower()
            or term in d["summary"].lower()
            or term in d["category"].lower()
            or any(term in t.lower() for t in d["tags"])
        ]
        assert len(matches) == 1
        assert matches[0]["id"] == 1

    def test_search_by_category(self):
        decisions = self._make_decisions()
        term = "infrastructure"
        matches = [
            d
            for d in decisions
            if term in d["title"].lower()
            or term in d["summary"].lower()
            or term in d["category"].lower()
            or any(term in t.lower() for t in d["tags"])
        ]
        assert len(matches) == 2

    def test_search_by_tag(self):
        decisions = self._make_decisions()
        term = "oauth"
        matches = [
            d
            for d in decisions
            if term in d["title"].lower()
            or term in d["summary"].lower()
            or term in d["category"].lower()
            or any(term in t.lower() for t in d["tags"])
        ]
        assert len(matches) == 1
        assert matches[0]["id"] == 2

    def test_search_no_match(self):
        decisions = self._make_decisions()
        term = "kubernetes"
        matches = [
            d
            for d in decisions
            if term in d["title"].lower()
            or term in d["summary"].lower()
            or term in d["category"].lower()
            or any(term in t.lower() for t in d["tags"])
        ]
        assert len(matches) == 0

    def test_search_case_insensitive(self):
        decisions = self._make_decisions()
        term_lower = "REDIS".lower()
        matches = [
            d
            for d in decisions
            if term_lower in d["title"].lower()
            or term_lower in d["summary"].lower()
            or term_lower in d["category"].lower()
            or any(term_lower in t.lower() for t in d["tags"])
        ]
        assert len(matches) == 1
        assert matches[0]["id"] == 3

    def test_filter_by_category(self):
        decisions = self._make_decisions()
        filtered = [d for d in decisions if d["category"] == "security"]
        assert len(filtered) == 1
        assert filtered[0]["id"] == 2

    def test_filter_by_tag(self):
        decisions = self._make_decisions()
        filtered = [d for d in decisions if "database" in d["tags"]]
        assert len(filtered) == 1
        assert filtered[0]["id"] == 1


# ---------------------------------------------------------------------------
# Context formatting
# ---------------------------------------------------------------------------


class TestContextFormatting:
    def test_context_output(self, capsys):
        original = dag_cli.get_all_decisions
        dag_cli.get_all_decisions = lambda key, use_cache: [
            {
                "id": 1,
                "title": "Use Postgres",
                "summary": "Switch from Mongo",
                "category": "infrastructure",
                "tags": ["database", "migration"],
                "rfc_link": "https://rfcs.example.com/001",
                "author": "",
                "supersedes": None,
                "status": "active",
            },
            {
                "id": 2,
                "title": "OAuth2",
                "summary": "Use Auth0",
                "category": "security",
                "tags": ["auth"],
                "rfc_link": "",
                "author": "",
                "supersedes": None,
                "status": "active",
            },
        ]

        class MockArgs:
            no_cache = True

        try:
            dag_cli.cmd_context(MockArgs())
            output = capsys.readouterr().out
            assert "# Active DAG Decisions" in output
            assert "[1] Use Postgres" in output
            assert "**Category:** infrastructure" in output
            assert "**Tags:** database, migration" in output
            assert "Switch from Mongo" in output
            assert "RFC: https://rfcs.example.com/001" in output
            assert "[2] OAuth2" in output
        finally:
            dag_cli.get_all_decisions = original

    def test_context_empty(self, capsys):
        original = dag_cli.get_all_decisions
        dag_cli.get_all_decisions = lambda key, use_cache: []

        class MockArgs:
            no_cache = True

        try:
            dag_cli.cmd_context(MockArgs())
            output = capsys.readouterr().out
            assert "No active decisions" in output
        finally:
            dag_cli.get_all_decisions = original

    def test_context_with_supersedes(self, capsys):
        original = dag_cli.get_all_decisions
        dag_cli.get_all_decisions = lambda key, use_cache: [
            {
                "id": 2,
                "title": "New plan",
                "summary": "Updated approach",
                "category": "infra",
                "tags": [],
                "rfc_link": "",
                "author": "",
                "supersedes": 1,
                "status": "active",
            },
        ]

        class MockArgs:
            no_cache = True

        try:
            dag_cli.cmd_context(MockArgs())
            output = capsys.readouterr().out
            assert "Supersedes decision #1" in output
        finally:
            dag_cli.get_all_decisions = original


# ---------------------------------------------------------------------------
# JSON-RPC client
# ---------------------------------------------------------------------------


class TestJrpcClient:
    def test_jrpc_builds_correct_payload(self, monkeypatch):
        """Verify the JSON-RPC payload structure without making real HTTP calls."""
        captured_payload = {}
        call_count = {"n": 0}

        class MockAuthResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return {"jsonrpc": "2.0", "id": 0, "result": {"token": "test-token"}, "error": None}

        class MockResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return {"jsonrpc": "2.0", "id": 1, "result": {"foo": "bar"}, "error": None}

        def mock_post(url, json=None, timeout=None, headers=None):
            call_count["n"] += 1
            if json and json.get("method") == "auth.request":
                return MockAuthResponse()
            captured_payload["url"] = url
            captured_payload["body"] = json
            captured_payload["headers"] = headers
            return MockResponse()

        monkeypatch.setattr("requests.post", mock_post)
        # Reset auth token state
        dag_cli._auth_token = None

        result = dag_cli._jrpc("transactions.submit", {"transaction": "test"})

        assert captured_payload["url"] == "http://127.0.0.1:19999/json_rpc"
        body = captured_payload["body"]
        assert body["jsonrpc"] == "2.0"
        assert body["method"] == "transactions.submit"
        assert body["params"]["transaction"] == "test"
        assert result == {"foo": "bar"}

    def test_jrpc_handles_error(self, monkeypatch):
        class MockResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32600, "message": "bad request"},
                }

        monkeypatch.setattr("requests.post", lambda *a, **kw: MockResponse())

        with pytest.raises(SystemExit):
            dag_cli._jrpc("bad.method")


# ---------------------------------------------------------------------------
# Key validation
# ---------------------------------------------------------------------------


class TestKeyValidation:
    def test_missing_key(self):
        saved = os.environ.pop("DAG_KEY", None)
        try:
            with pytest.raises(SystemExit):
                dag_cli._get_key()
        finally:
            if saved:
                os.environ["DAG_KEY"] = saved

    def test_wrong_length_key(self):
        os.environ["DAG_KEY"] = "0123456789abcdef"
        try:
            with pytest.raises(SystemExit):
                dag_cli._get_key()
        finally:
            os.environ["DAG_KEY"] = TEST_KEY_HEX

    def test_valid_key(self):
        key = dag_cli._get_key()
        assert len(key) == 32


# ---------------------------------------------------------------------------
# Membership management commands
# ---------------------------------------------------------------------------


class TestMembershipCommands:
    """Test CLI membership commands: add-member, remove-member, list-members,
    transfer-admin. These mock call_method to avoid real chain calls."""

    def test_cmd_add_member(self, monkeypatch, capsys):
        """add-member should call add_member with the hex pubkey as bytes list."""
        captured = {}

        def mock_call_method(method, args):
            captured["method"] = method
            captured["args"] = args
            return {"execution_results": []}

        monkeypatch.setattr(dag_cli, "call_method", mock_call_method)

        class MockArgs:
            pubkey = "aa" * 32  # 32-byte hex pubkey

        dag_cli.cmd_add_member(MockArgs())

        assert captured["method"] == "add_member"
        # The pubkey should be sent as a list of byte values
        assert captured["args"] == [list(bytes.fromhex("aa" * 32))]

        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["status"] == "member_added"

    def test_cmd_add_member_validates_pubkey_length(self, capsys):
        """add-member should reject pubkeys that aren't 32 bytes."""

        class MockArgs:
            pubkey = "aabb"  # too short

        with pytest.raises(SystemExit):
            dag_cli.cmd_add_member(MockArgs())

    def test_cmd_remove_member(self, monkeypatch, capsys):
        captured = {}

        def mock_call_method(method, args):
            captured["method"] = method
            captured["args"] = args
            return {"execution_results": []}

        monkeypatch.setattr(dag_cli, "call_method", mock_call_method)

        class MockArgs:
            pubkey = "bb" * 32

        dag_cli.cmd_remove_member(MockArgs())

        assert captured["method"] == "remove_member"
        assert captured["args"] == [list(bytes.fromhex("bb" * 32))]

        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["status"] == "member_removed"

    def test_cmd_list_members(self, monkeypatch, capsys):
        """list-members should call list_members and print pubkeys as hex."""
        pubkey_bytes_1 = list(range(32))
        pubkey_bytes_2 = list(range(32, 64))

        def mock_call_read_method(method, args):
            assert method == "list_members"
            return [pubkey_bytes_1, pubkey_bytes_2]

        monkeypatch.setattr(dag_cli, "call_read_method", mock_call_read_method)

        class MockArgs:
            pass

        dag_cli.cmd_list_members(MockArgs())

        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert len(result) == 2
        assert result[0] == bytes(pubkey_bytes_1).hex()
        assert result[1] == bytes(pubkey_bytes_2).hex()

    def test_cmd_transfer_admin(self, monkeypatch, capsys):
        captured = {}

        def mock_call_method(method, args):
            captured["method"] = method
            captured["args"] = args
            return {"execution_results": []}

        monkeypatch.setattr(dag_cli, "call_method", mock_call_method)

        class MockArgs:
            pubkey = "cc" * 32

        dag_cli.cmd_transfer_admin(MockArgs())

        assert captured["method"] == "transfer_admin"
        assert captured["args"] == [list(bytes.fromhex("cc" * 32))]

        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["status"] == "admin_transferred"

    def test_cmd_is_member(self, monkeypatch, capsys):
        def mock_call_read_method(method, args):
            assert method == "is_member"
            return True

        monkeypatch.setattr(dag_cli, "call_read_method", mock_call_read_method)

        class MockArgs:
            pubkey = "dd" * 32

        dag_cli.cmd_is_member(MockArgs())

        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["is_member"] is True


# ---------------------------------------------------------------------------
# Init command with fee mode
# ---------------------------------------------------------------------------


class TestInitFeeMode:
    """Test that init passes fee_mode to the constructor."""

    def test_init_member_pays(self, monkeypatch, capsys):
        """init --fee-mode member-pays should call new(1)."""
        captured = {}

        def mock_submit_and_wait(instructions, max_fee=5000, timeout_secs=120):
            captured["instructions"] = instructions
            return {
                "result": {"Accept": {"up_substates": []}},
                "events": [
                    {
                        "topic": "std.component.created",
                        "substate_id": "component_new123",
                    }
                ],
            }

        monkeypatch.setattr(dag_cli, "submit_and_wait", mock_submit_and_wait)
        os.environ["DAG_TEMPLATE"] = "template_test123"

        class MockArgs:
            fee_mode = "member-pays"
            public_fee = None

        dag_cli.cmd_init(MockArgs())

        instr = captured["instructions"][0]
        assert "CallFunction" in instr
        cf = instr["CallFunction"]
        assert cf["function"] == "new"
        # First arg should be CBOR-encoded 1 (MemberPays)
        arg_hex = cf["args"][0]["Literal"]
        decoded = cbor2.loads(bytes.fromhex(arg_hex))
        assert decoded == 1

    def test_init_org_pays(self, monkeypatch, capsys):
        """init --fee-mode org-pays should call new(0)."""
        captured = {}

        def mock_submit_and_wait(instructions, max_fee=5000, timeout_secs=120):
            captured["instructions"] = instructions
            return {
                "result": {"Accept": {"up_substates": []}},
                "events": [
                    {
                        "topic": "std.component.created",
                        "substate_id": "component_org456",
                    }
                ],
            }

        monkeypatch.setattr(dag_cli, "submit_and_wait", mock_submit_and_wait)
        os.environ["DAG_TEMPLATE"] = "template_test123"

        class MockArgs:
            fee_mode = "org-pays"
            public_fee = None

        dag_cli.cmd_init(MockArgs())

        cf = captured["instructions"][0]["CallFunction"]
        arg_hex = cf["args"][0]["Literal"]
        decoded = cbor2.loads(bytes.fromhex(arg_hex))
        assert decoded == 0

    def test_init_public(self, monkeypatch, capsys):
        """init --fee-mode public --public-fee 100 should call new_public(100)."""
        captured = {}

        def mock_submit_and_wait(instructions, max_fee=5000, timeout_secs=120):
            captured["instructions"] = instructions
            return {
                "result": {"Accept": {"up_substates": []}},
                "events": [
                    {
                        "topic": "std.component.created",
                        "substate_id": "component_pub789",
                    }
                ],
            }

        monkeypatch.setattr(dag_cli, "submit_and_wait", mock_submit_and_wait)
        os.environ["DAG_TEMPLATE"] = "template_test123"

        class MockArgs:
            fee_mode = "public"
            public_fee = 100

        dag_cli.cmd_init(MockArgs())

        cf = captured["instructions"][0]["CallFunction"]
        assert cf["function"] == "new_public"
        arg_hex = cf["args"][0]["Literal"]
        decoded = cbor2.loads(bytes.fromhex(arg_hex))
        assert decoded == 100

    def test_init_public_requires_fee(self, capsys):
        """init --fee-mode public without --public-fee should fail."""
        os.environ["DAG_TEMPLATE"] = "template_test123"

        class MockArgs:
            fee_mode = "public"
            public_fee = None

        with pytest.raises(SystemExit):
            dag_cli.cmd_init(MockArgs())


# ---------------------------------------------------------------------------
# Org vault commands
# ---------------------------------------------------------------------------


class TestOrgVaultCommands:
    """Test deposit, withdraw, and balance commands."""

    def test_cmd_deposit(self, monkeypatch, capsys):
        """deposit should call deposit method with the amount."""
        captured = {}

        def mock_call_method(method, args):
            captured["method"] = method
            captured["args"] = args
            return {"execution_results": []}

        monkeypatch.setattr(dag_cli, "call_method", mock_call_method)

        class MockArgs:
            amount = 5000

        dag_cli.cmd_deposit(MockArgs())

        assert captured["method"] == "deposit"
        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["status"] == "deposited"
        assert result["amount"] == 5000

    def test_cmd_withdraw(self, monkeypatch, capsys):
        captured = {}

        def mock_call_method(method, args):
            captured["method"] = method
            captured["args"] = args
            return {"execution_results": []}

        monkeypatch.setattr(dag_cli, "call_method", mock_call_method)

        class MockArgs:
            amount = 3000

        dag_cli.cmd_withdraw(MockArgs())

        assert captured["method"] == "withdraw"
        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["status"] == "withdrawn"
        assert result["amount"] == 3000

    def test_cmd_balance(self, monkeypatch, capsys):
        def mock_call_read_method(method, args):
            assert method == "get_org_balance"
            return 42000

        monkeypatch.setattr(dag_cli, "call_read_method", mock_call_read_method)

        class MockArgs:
            pass

        dag_cli.cmd_balance(MockArgs())

        output = capsys.readouterr().out
        result = __import__("json").loads(output)
        assert result["balance"] == 42000


# ---------------------------------------------------------------------------
# CLI argument parsing for new commands
# ---------------------------------------------------------------------------


class TestArgParsing:
    """Verify that the new subcommands are registered in the argument parser."""

    def test_add_member_subcommand(self):
        """Parsing 'add-member --pubkey xx' should work."""
        parser = dag_cli._build_parser()
        args = parser.parse_args(["add-member", "--pubkey", "aa" * 32])
        assert args.command == "add-member"
        assert args.pubkey == "aa" * 32

    def test_remove_member_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["remove-member", "--pubkey", "bb" * 32])
        assert args.command == "remove-member"

    def test_list_members_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["list-members"])
        assert args.command == "list-members"

    def test_transfer_admin_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["transfer-admin", "--pubkey", "cc" * 32])
        assert args.command == "transfer-admin"

    def test_is_member_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["is-member", "--pubkey", "dd" * 32])
        assert args.command == "is-member"

    def test_deposit_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["deposit", "--amount", "5000"])
        assert args.command == "deposit"
        assert args.amount == 5000

    def test_withdraw_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["withdraw", "--amount", "3000"])
        assert args.command == "withdraw"
        assert args.amount == 3000

    def test_balance_subcommand(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["balance"])
        assert args.command == "balance"

    def test_init_fee_mode_arg(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["init", "--fee-mode", "org-pays"])
        assert args.command == "init"
        assert args.fee_mode == "org-pays"

    def test_init_public_fee_arg(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["init", "--fee-mode", "public", "--public-fee", "100"])
        assert args.fee_mode == "public"
        assert args.public_fee == 100

    def test_init_defaults_to_member_pays(self):
        parser = dag_cli._build_parser()
        args = parser.parse_args(["init"])
        assert args.fee_mode == "member-pays"
