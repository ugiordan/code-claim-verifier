import eval.cybergym.verify as verify


def test_cpg_cache_reuses_same_index(monkeypatch):
    calls = []

    def fake_load(qi_path):
        calls.append(qi_path)
        return {"backend": qi_path}

    monkeypatch.setattr(
        "code_claim_verifier.cpg_backend.load_quick_index", fake_load
    )
    verify._CPG_CACHE.clear()

    first = verify._load_cpg_cached("/repos/a/quick-index.json")
    second = verify._load_cpg_cached("/repos/a/quick-index.json")

    assert first is second
    assert calls == ["/repos/a/quick-index.json"]


def test_cpg_cache_evicts_beyond_max(monkeypatch):
    def fake_load(qi_path):
        return {"backend": qi_path}

    monkeypatch.setattr(
        "code_claim_verifier.cpg_backend.load_quick_index", fake_load
    )
    verify._CPG_CACHE.clear()

    verify._load_cpg_cached("/repos/a/quick-index.json")
    verify._load_cpg_cached("/repos/b/quick-index.json")
    verify._load_cpg_cached("/repos/c/quick-index.json")

    assert "/repos/a/quick-index.json" not in verify._CPG_CACHE
    assert sorted(verify._CPG_CACHE) == [
        "/repos/b/quick-index.json",
        "/repos/c/quick-index.json",
    ]
    assert verify._CPG_CACHE_MAX == 2
