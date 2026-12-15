import json
import shutil

from eval import provenance


def test_snapshot_digest_cached_across_calls(tmp_path, monkeypatch):
    cache_file = tmp_path / "digest-cache.json"
    monkeypatch.setenv("CCV_SNAPSHOT_CACHE", str(cache_file))
    provenance._SNAPSHOT_CACHE.clear()
    provenance._SNAPSHOT_CACHE_LOADED = False

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.c").write_text("int main() {}\n")

    first = provenance.snapshot_digest(str(repo))
    assert cache_file.is_file()
    second = provenance.snapshot_digest(str(repo))
    assert first == second
    assert json.loads(cache_file.read_text())[str(repo.resolve())] == first


def test_snapshot_cache_loads_persisted_entries(tmp_path, monkeypatch):
    cache_file = tmp_path / "digest-cache.json"
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    real_digest = provenance.snapshot_digest(str(repo))

    cache_file.write_text(json.dumps({str(repo.resolve()): real_digest}))
    # Fresh process state: cache empty, not yet loaded.
    provenance._SNAPSHOT_CACHE.clear()
    provenance._SNAPSHOT_CACHE_LOADED = False
    monkeypatch.setenv("CCV_SNAPSHOT_CACHE", str(cache_file))
    assert provenance.snapshot_digest(str(repo)) == real_digest
    # The tree was never walked in this process; remove it to prove the
    # cached value was used.

    shutil.rmtree(repo)
    assert provenance.snapshot_digest(str(repo)) == real_digest


def test_snapshot_cache_disabled_without_env(tmp_path, monkeypatch):
    monkeypatch.delenv("CCV_SNAPSHOT_CACHE", raising=False)
    provenance._SNAPSHOT_CACHE.clear()
    provenance._SNAPSHOT_CACHE_LOADED = False

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "b.go").write_text("package main\n")
    assert provenance.snapshot_digest(str(repo))
