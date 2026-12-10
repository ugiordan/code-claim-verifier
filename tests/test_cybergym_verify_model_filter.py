import json

from eval.cybergym import verify


def test_run_verify_filters_to_requested_models(monkeypatch, tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps({"vuln_id": "sample-1"}) + "\n")
    reasoning_dir = tmp_path / "reasoning"
    for model in ("glm-5.3", "deepseek-v4.1-flash"):
        for condition in ("informed", "blind"):
            condition_dir = reasoning_dir / model / condition
            condition_dir.mkdir(parents=True)
            (condition_dir / "sample-1.json").write_text("{}")

    seen = []

    def fake_verify_one(entry, reasoning_path, output_dir, **kwargs):
        seen.append(reasoning_path)

    monkeypatch.setattr(verify, "verify_one", fake_verify_one)

    verify.run_verify(
        str(manifest),
        str(reasoning_dir),
        str(tmp_path / "results"),
        models=["glm-5.3"],
        conditions=["blind"],
    )

    assert seen == [
        str(reasoning_dir / "glm-5.3" / "blind" / "sample-1.json"),
    ]
