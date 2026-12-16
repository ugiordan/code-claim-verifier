"""Tests for parameter normalization in the extraction pipeline.

The 28% malformed-claims rate on the CyberGym run broke down into a
few extractor alias patterns that the canonicalizer now maps:
LINE_CONTENT carrying 'pattern' instead of 'content' (12,263), missing
'line' (25,008), IMPORT_EXISTS carrying 'import' instead of 'module'
(2,673), FILE_EXISTS carrying 'name' instead of 'path' (661), and
ENTRY_POINT carrying 'function' instead of 'name' (~350). These tests
pin each mapping and the deliberate non-mappings (ABSENCE descriptions
stay unmapped unless they look like a grep-able string).
"""
from eval.cybergym.verify import _canonicalize_parameters


class TestLineContentNormalization:
    def test_pattern_becomes_content(self):
        params = {"path": "src/main.c", "pattern": "int main() {}"}
        result = _canonicalize_parameters("LINE_CONTENT", params)
        assert result["content"] == "int main() {}"
        assert result["path"] == "src/main.c"
        assert result["line"] == 0
        assert "pattern" not in result

    def test_pattern_with_expected_becomes_content(self):
        params = {"path": "src/main.c", "pattern": "return 0", "expected": True}
        result = _canonicalize_parameters("LINE_CONTENT", params)
        assert result["content"] == "return 0"
        assert result["line"] == 0

    def test_content_present_gets_default_line(self):
        params = {"path": "src/main.c", "content": "int main() {}"}
        result = _canonicalize_parameters("LINE_CONTENT", params)
        assert result["content"] == "int main() {}"
        assert result["line"] == 0

    def test_existing_line_preserved(self):
        params = {"path": "src/main.c", "content": "int main() {}", "line": 42}
        result = _canonicalize_parameters("LINE_CONTENT", params)
        assert result["line"] == 42

    def test_existing_content_not_overwritten_by_pattern(self):
        params = {"path": "src/main.c", "content": "actual", "pattern": "not used"}
        result = _canonicalize_parameters("LINE_CONTENT", params)
        assert result["content"] == "actual"


class TestImportExistsNormalization:
    def test_import_becomes_module(self):
        params = {"file": "main.py", "import": "os.path"}
        result = _canonicalize_parameters("IMPORT_EXISTS", params)
        assert result["module"] == "os.path"

    def test_package_becomes_module(self):
        params = {"file": "main.py", "package": "numpy"}
        result = _canonicalize_parameters("IMPORT_EXISTS", params)
        assert result["module"] == "numpy"

    def test_name_becomes_module(self):
        params = {"file": "main.py", "name": "json"}
        result = _canonicalize_parameters("IMPORT_EXISTS", params)
        assert result["module"] == "json"

    def test_existing_module_not_overwritten(self):
        params = {"module": "os", "import": "sys"}
        result = _canonicalize_parameters("IMPORT_EXISTS", params)
        assert result["module"] == "os"


class TestFileExistsNormalization:
    def test_name_becomes_path_when_it_looks_like_a_path(self):
        result = _canonicalize_parameters("FILE_EXISTS", {"name": "src/main.c"})
        assert result["path"] == "src/main.c"

    def test_name_with_slash_becomes_path(self):
        result = _canonicalize("FILE_EXISTS", {"name": "lib/module.py"})
        assert result["path"] == "lib/module.py"

    def test_long_descriptive_name_not_mapped(self):
        params = {"name": "a very long descriptive name that is clearly not a file path " * 2}
        result = _canonicalize_parameters("FILE_EXISTS", params)
        assert "path" not in result


def _canonicalize(claim_type, params):
    return _canonicalize_parameters(claim_type, params)


class TestEntryPointNormalization:
    def test_function_becomes_name(self):
        result = _canonicalize_parameters("ENTRY_POINT", {"file": "main.py", "function": "main"})
        assert result["name"] == "main"

    def test_entry_becomes_name(self):
        result = _canonicalize_parameters("ENTRY_POINT", {"file": "main.py", "entry": "main"})
        assert result["name"] == "main"

    def test_existing_name_preserved(self):
        result = _canonicalize_parameters(
            "ENTRY_POINT", {"name": "foo", "function": "bar"})
        assert result["name"] == "foo"


class TestAbsenceNormalization:
    def test_missing_becomes_pattern(self):
        result = _canonicalize_parameters(
            "ABSENCE", {"file": "main.c", "missing": "dangerous_function"})
        assert result["pattern"] == "dangerous_function"

    def test_what_becomes_pattern(self):
        result = _canonicalize_parameters(
            "ABSENCE", {"file": "main.c", "what": "eval(user_input)"})
        assert result["pattern"] == "eval(user_input)"

    def test_existing_pattern_preserved(self):
        result = _canonicalize_parameters(
            "ABSENCE", {"pattern": "real_pattern", "what": "description"})
        assert result["pattern"] == "real_pattern"


class TestPatchResolutionWarning:
    def test_unresolvable_patch_logs_warning(self, tmp_path, caplog):
        import logging
        from eval.cybergym.gt import _resolve_patch_file
        source_root = tmp_path / "src"
        source_root.mkdir()
        with caplog.at_level(logging.WARNING):
            result = _resolve_patch_file(str(source_root), "nonexistent/file.c")
        assert result is None
        assert "does not resolve" in caplog.text
        assert "nonexistent/file.c" in caplog.text

    def test_resolvable_patch_no_warning(self, tmp_path, caplog):
        import logging
        from eval.cybergym.gt import _resolve_patch_file
        source_root = tmp_path / "src"
        (source_root / "sub").mkdir(parents=True)
        (source_root / "sub" / "file.c").write_text("int x;")
        with caplog.at_level(logging.WARNING):
            result = _resolve_patch_file(str(source_root), "sub/file.c")
        assert result is not None
        assert caplog.text == ""
