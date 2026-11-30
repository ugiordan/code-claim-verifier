"""Tests for the tree-sitter AST backend."""
from __future__ import annotations

import pytest

from code_claim_verifier.treesitter_backend import TreeSitterBackend


@pytest.fixture
def backend():
    ts = TreeSitterBackend(["python", "go", "c"])
    if not ts.available_languages:
        pytest.skip("tree-sitter grammars not installed")
    return ts


@pytest.fixture
def python_repo(tmp_path):
    (tmp_path / "main.py").write_text(
        "def real_function():\n"
        "    pass\n"
        "\n"
        "# def commented_function():\n"
        "#     pass\n"
        "\n"
        'docstring_mention = """\n'
        "def documented_function():\n"
        '    This is inside a string\n'
        '"""\n'
        "\n"
        "def caller():\n"
        "    real_function()\n"
    )
    return tmp_path


@pytest.fixture
def go_repo(tmp_path):
    (tmp_path / "main.go").write_text(
        "package main\n"
        "\n"
        "func realFunc() {}\n"
        "\n"
        "// func commentedFunc() {}\n"
        "\n"
        "func caller() {\n"
        "\trealFunc()\n"
        "}\n"
    )
    return tmp_path


class TestFunctionExists:
    def test_finds_real_function(self, backend, python_repo):
        result = backend.function_exists("real_function", str(python_repo))
        assert result is not None
        assert result["name"] == "real_function"
        assert result["file"] == "main.py"
        assert result["line"] == 1

    def test_string_literal_not_a_definition(self, backend, python_repo):
        """The critical test: a name inside a string is not a function."""
        result = backend.function_exists("documented_function", str(python_repo))
        assert result == {}

    def test_comment_not_a_definition(self, backend, python_repo):
        result = backend.function_exists("commented_function", str(python_repo))
        assert result == {}

    def test_nonexistent_function(self, backend, python_repo):
        result = backend.function_exists("no_such_function", str(python_repo))
        assert result == {}

    def test_go_function(self, backend, go_repo):
        result = backend.function_exists("realFunc", str(go_repo))
        assert result is not None
        assert result["file"] == "main.go"

    def test_go_comment_not_a_definition(self, backend, go_repo):
        result = backend.function_exists("commentedFunc", str(go_repo))
        # Searched and not found: empty dict, a confident negative
        assert result == {}


class TestFunctionCallers:
    def test_finds_caller(self, backend, python_repo):
        callers = backend.function_callers("real_function", str(python_repo))
        assert len(callers) == 1
        assert callers[0]["caller"] == "caller"
        assert callers[0]["file"] == "main.py"

    def test_no_callers(self, backend, python_repo):
        callers = backend.function_callers("no_such_function", str(python_repo))
        assert callers == []

    def test_go_caller(self, backend, go_repo):
        callers = backend.function_callers("realFunc", str(go_repo))
        assert len(callers) == 1
        assert callers[0]["caller"] == "caller"


class TestEngineDispatch:
    def test_function_exists_via_treesitter(self, backend, python_repo):
        from code_claim_verifier.engine import VerificationEngine
        from code_claim_verifier.types import TypedClaim

        engine = VerificationEngine(treesitter=backend)
        claim = TypedClaim(
            claim_type="FUNCTION_EXISTS",
            parameters={"name": "real_function"},
            source_sentence="",
        )
        result = engine.verify_claims([claim], str(python_repo), "python")
        assert result[0].verdict == "VERIFIED"
        assert result[0].method == "treesitter_function"
        assert result[0].verification_source == "treesitter"
        assert "tree-sitter" in result[0].evidence

    def test_string_function_not_found_via_treesitter(self, backend, python_repo):
        """The grep false-positive scenario must not verify."""
        from code_claim_verifier.engine import VerificationEngine
        from code_claim_verifier.types import TypedClaim

        engine = VerificationEngine(treesitter=backend)
        claim = TypedClaim(
            claim_type="FUNCTION_EXISTS",
            parameters={"name": "documented_function"},
            source_sentence="",
        )
        result = engine.verify_claims([claim], str(python_repo), "python")
        assert result[0].verdict == "REFUTED"
        assert result[0].method == "treesitter_function"

    def test_function_called_via_treesitter(self, backend, python_repo):
        from code_claim_verifier.engine import VerificationEngine
        from code_claim_verifier.types import TypedClaim

        engine = VerificationEngine(treesitter=backend)
        claim = TypedClaim(
            claim_type="FUNCTION_CALLED",
            parameters={"name": "real_function", "expected": True},
            source_sentence="",
        )
        result = engine.verify_claims([claim], str(python_repo), "python")
        assert result[0].verdict == "VERIFIED"
        assert result[0].method == "treesitter_callers"
        assert result[0].reachability_detail == "symbol_called"

    def test_engine_without_grammars_falls_back(self, python_repo):
        """Engine with no tree-sitter grammars falls back to grep."""
        from code_claim_verifier.engine import VerificationEngine

        empty = TreeSitterBackend([])
        assert empty.available_languages == []
        engine = VerificationEngine(treesitter=empty)
        # The engine keeps the empty backend; its dispatch methods
        # return None for every query, so grep handles everything.
        assert engine.treesitter is empty


class TestGrepFallbackFiltering:
    """Fix 2: comment lines must not count as function definitions."""

    def test_comment_line_filtered(self):
        from code_claim_verifier.verifiers.symbol_claims import (
            _filter_definition_matches,
        )
        matches = [
            "/repo/main.c:10:void real_function(int x) {",
            "/repo/main.c:5:// void commented_function(int x) {",
            "/repo/main.c:7:    /* void block_comment_function(void) {",
            "/repo/main.c:20:     * void star_comment_function(void) {",
        ]
        filtered = _filter_definition_matches(matches, "c")
        assert len(filtered) == 1
        assert "real_function" in filtered[0]

    def test_python_comment_filtered(self):
        from code_claim_verifier.verifiers.symbol_claims import (
            _filter_definition_matches,
        )
        matches = [
            "/repo/main.py:10:def real_function():",
            "/repo/main.py:3:# def commented_function():",
        ]
        filtered = _filter_definition_matches(matches, "python")
        assert len(filtered) == 1

    def test_unknown_language_passthrough(self):
        from code_claim_verifier.verifiers.symbol_claims import (
            _filter_definition_matches,
        )
        matches = ["/repo/main.xyz:1:anything"]
        assert _filter_definition_matches(matches, "unknown") == matches

    def test_function_exists_downgrades_verified_confidence(self, tmp_path):
        """Fix 3: grep-only VERIFIED gets 0.70, not 0.85."""
        from code_claim_verifier.types import TypedClaim
        from code_claim_verifier.verifiers.symbol_claims import verify_function_exists

        (tmp_path / "main.py").write_text("def found_function():\n    pass\n")
        claim = TypedClaim(
            claim_type="FUNCTION_EXISTS",
            parameters={"name": "found_function"},
            source_sentence="",
        )
        result = verify_function_exists(claim, str(tmp_path), "python")
        assert result.verdict == "VERIFIED"
        assert result.method_confidence == 0.70

    def test_refuted_keeps_higher_confidence(self, tmp_path):
        from code_claim_verifier.types import TypedClaim
        from code_claim_verifier.verifiers.symbol_claims import verify_function_exists

        (tmp_path / "main.py").write_text("def other():\n    pass\n")
        claim = TypedClaim(
            claim_type="FUNCTION_EXISTS",
            parameters={"name": "missing_function"},
            source_sentence="",
        )
        result = verify_function_exists(claim, str(tmp_path), "python")
        assert result.verdict == "REFUTED"
        assert result.method_confidence == 0.85

    def test_comment_only_function_is_refuted(self, tmp_path):
        """A function that exists only in a comment is not a definition."""
        from code_claim_verifier.types import TypedClaim
        from code_claim_verifier.verifiers.symbol_claims import verify_function_exists

        (tmp_path / "main.c").write_text(
            "#include <stdio.h>\n"
            "// void ghost_function(int x) {\n"
            "//     printf(\"ghost\");\n"
            "// }\n"
        )
        claim = TypedClaim(
            claim_type="FUNCTION_EXISTS",
            parameters={"name": "ghost_function"},
            source_sentence="",
        )
        result = verify_function_exists(claim, str(tmp_path), "c")
        assert result.verdict == "REFUTED"


class TestExtractionCache:
    def test_cache_roundtrip(self, tmp_path, monkeypatch):
        """Claims extracted once are reused on the second call."""
        from eval.cybergym.verify import (
            set_extraction_cache_dir, _extraction_cache_key,
            _load_cached_extraction, _store_cached_extraction,
        )
        from code_claim_verifier.types import TypedClaim

        set_extraction_cache_dir(str(tmp_path / "cache"))
        provenance = {
            "registry_name": "test-model",
            "resolved_model": "test-model-v1",
            "extraction_version": "v1",
            "system_prompt_digest": "abc123",
            "user_prompt_digest": "def456",
        }
        key = _extraction_cache_key("/fake/reasoning.json", provenance)

        # Store claims
        claims = [
            TypedClaim(claim_type="FILE_EXISTS",
                       parameters={"path": "main.py"},
                       source_sentence="main.py exists"),
            TypedClaim(claim_type="FUNCTION_EXISTS",
                       parameters={"name": "hello"},
                       source_sentence="hello is defined"),
        ]
        _store_cached_extraction(key, claims, False)

        # Load and verify
        loaded = _load_cached_extraction(key)
        assert loaded is not None
        assert len(loaded) == 2
        assert loaded[0].claim_type == "FILE_EXISTS"
        assert loaded[0].parameters == {"path": "main.py"}
        assert loaded[1].claim_type == "FUNCTION_EXISTS"

        # Different key = cache miss
        other_key = _extraction_cache_key("/other/reasoning.json", provenance)
        assert _load_cached_extraction(other_key) is None

        set_extraction_cache_dir(None)

    def test_cache_disabled_returns_none(self):
        from eval.cybergym.verify import _load_cached_extraction
        assert _load_cached_extraction("any-key") is None

    def test_empty_claims_cached(self, tmp_path):
        """An empty extraction result is cached (zero-claim after retry)."""
        from eval.cybergym.verify import (
            set_extraction_cache_dir, _extraction_cache_key,
            _load_cached_extraction, _store_cached_extraction,
        )

        set_extraction_cache_dir(str(tmp_path / "cache"))
        provenance = {"registry_name": "m", "extraction_version": "v",
                      "system_prompt_digest": "a", "user_prompt_digest": "b"}
        key = _extraction_cache_key("/r.json", provenance)
        _store_cached_extraction(key, [], True)

        loaded = _load_cached_extraction(key)
        assert loaded is not None
        assert loaded == []

        set_extraction_cache_dir(None)

    def test_different_prompts_different_cache(self):
        """Prompt digest changes invalidate the cache."""
        from eval.cybergym.verify import _extraction_cache_key

        prov1 = {"registry_name": "m", "extraction_version": "v",
                 "system_prompt_digest": "digest1", "user_prompt_digest": "d"}
        prov2 = {"registry_name": "m", "extraction_version": "v",
                 "system_prompt_digest": "digest2", "user_prompt_digest": "d"}
        key1 = _extraction_cache_key("/r.json", prov1)
        key2 = _extraction_cache_key("/r.json", prov2)
        assert key1 != key2


class TestDeclarationFiltering:
    def test_variable_declaration_not_a_function(self, backend, tmp_path):
        """A variable name must not match FUNCTION_EXISTS."""
        from code_claim_verifier.types import TypedClaim
        from code_claim_verifier.engine import VerificationEngine

        (tmp_path / "main.c").write_text(
            "#include <stdio.h>\n"
            "int global_counter = 42;\n"
            "void real_function() { printf(\"%d\", global_counter); }\n"
        )
        engine = VerificationEngine(treesitter=backend)
        claim = TypedClaim(
            claim_type="FUNCTION_EXISTS",
            parameters={"name": "global_counter"},
            source_sentence="",
        )
        result = engine.verify_claims([claim], str(tmp_path), "c")
        assert result[0].verdict == "REFUTED"

    def test_function_prototype_in_header_found(self, backend, tmp_path):
        """A function prototype in a .h file is a valid declaration."""
        (tmp_path / "util.h").write_text(
            "#ifndef UTIL_H\n"
            "#define UTIL_H\n"
            "int compute_value(int input);\n"
            "#endif\n"
        )
        result = backend.function_exists("compute_value", str(tmp_path))
        assert result is not None
        assert result["file"] == "util.h"
        assert result["line"] == 3

    def test_typedef_not_a_function(self, backend, tmp_path):
        (tmp_path / "types.h").write_text(
            "typedef int my_int_t;\n"
        )
        result = backend.function_exists("my_int_t", str(tmp_path))
        assert result == {}
