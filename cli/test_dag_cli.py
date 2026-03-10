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

        class MockResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return {"jsonrpc": "2.0", "id": 1, "result": {"foo": "bar"}}

        def mock_post(url, json=None, timeout=None):
            captured_payload["url"] = url
            captured_payload["body"] = json
            return MockResponse()

        monkeypatch.setattr("requests.post", mock_post)

        result = dag_cli._jrpc("transactions.submit", {"transaction": "test"})

        assert captured_payload["url"] == "http://127.0.0.1:19999"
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
