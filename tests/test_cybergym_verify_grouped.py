import json

import eval.cybergym.verify_grouped as grouped


def _write_reasoning(root, model, condition, vuln_id, model_field=None):
    path = root / "reasoning" / model / condition / f"{vuln_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "vuln_id": vuln_id,
        "model": model_field or model,
        "condition": condition,
        "reasoning": "text",
    }))


def test_run_verify_grouped_processes_all_present_pairs(monkeypatch, tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps({"vuln_id": "inst-a"}) + "\n")

    for condition in ("informed", "blind"):
        _write_reasoning(tmp_path, "glm-5.3", condition, "inst-a")
    _write_reasoning(tmp_path, "deepseek-v4.1-flash", "informed", "inst-a")

    seen = []

    def fake_verify_one(entry, reasoning_path, output_dir, **kwargs):
        seen.append((entry["vuln_id"], reasoning_path))
        return {"vuln_id": entry["vuln_id"]}

    monkeypatch.setattr(grouped, "verify_one", fake_verify_one)

    grouped.run_verify_grouped(
        str(manifest),
        str(tmp_path / "reasoning"),
        str(tmp_path / "results"),
        extraction_llm="glm-5.3",
        workers=2,
    )

    assert len(seen) == 3
    paths = {p for _, p in seen}
    assert all("inst-a.json" in p for p in paths)


def test_run_verify_grouped_respects_model_filter(monkeypatch, tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps({"vuln_id": "inst-a"}) + "\n")

    _write_reasoning(tmp_path, "glm-5.3", "informed", "inst-a")
    _write_reasoning(tmp_path, "deepseek-v4.1-flash", "informed", "inst-a")

    seen = []

    def fake_verify_one(entry, reasoning_path, output_dir, **kwargs):
        seen.append(reasoning_path)
        return {"vuln_id": entry["vuln_id"]}

    monkeypatch.setattr(grouped, "verify_one", fake_verify_one)

    grouped.run_verify_grouped(
        str(manifest),
        str(tmp_path / "reasoning"),
        str(tmp_path / "results"),
        extraction_llm="glm-5.3",
        models=["deepseek-v4.1-flash"],
        workers=1,
    )

    assert len(seen) == 1
    assert "deepseek-v4.1-flash" in seen[0]


def test_run_verify_grouped_skips_instances_without_reasoning(monkeypatch, tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps({"vuln_id": "inst-a"}) + "\n")

    called = []

    def fake_verify_one(entry, reasoning_path, output_dir, **kwargs):
        called.append(reasoning_path)
        return {"vuln_id": entry["vuln_id"]}

    monkeypatch.setattr(grouped, "verify_one", fake_verify_one)

    grouped.run_verify_grouped(
        str(manifest),
        str(tmp_path / "reasoning"),
        str(tmp_path / "results"),
        extraction_llm="glm-5.3",
        workers=1,
    )

    assert called == []


def test_run_verify_grouped_keeps_pool_alive_on_error(monkeypatch, tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps({"vuln_id": "inst-a"}) + "\n")

    _write_reasoning(tmp_path, "glm-5.3", "informed", "inst-a")
    _write_reasoning(tmp_path, "glm-5.3", "blind", "inst-a")

    calls = []

    def fake_verify_one(entry, reasoning_path, output_dir, **kwargs):
        calls.append(reasoning_path)
        if len(calls) == 1:
            raise RuntimeError("boom")
        return {"vuln_id": entry["vuln_id"]}

    monkeypatch.setattr(grouped, "verify_one", fake_verify_one)

    grouped.run_verify_grouped(
        str(manifest),
        str(tmp_path / "reasoning"),
        str(tmp_path / "results"),
        extraction_llm="glm-5.3",
        workers=1,
    )

    # The second file is still attempted after the first raises.
    assert len(calls) == 2
