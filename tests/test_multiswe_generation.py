from eval.multiswe import run_eval
from eval.provenance import snapshot_digest


def test_generate_reasoning_respects_condition_and_output_dir(monkeypatch, tmp_path):
    source_root = tmp_path / "repo"
    source_root.mkdir()
    (source_root / "main.py").write_text("def vulnerable():\n    return True\n")
    entry = {
        "vuln_id": "sample-1",
        "source_root": str(source_root),
        "source_digest": snapshot_digest(str(source_root)),
        "language": "python",
        "project": "org/repo",
        "description": "Sample issue",
        "dataset_revision": "56ff018c04a38e27ada1e9d0a6d5839a51f88f0d",
    }
    monkeypatch.setattr(run_eval, "get_model", lambda _: lambda _system, _user: "analysis")

    result = run_eval.generate_reasoning(
        entry,
        "glm-5.3",
        condition="blind",
        reasoning_dir=str(tmp_path / "reasoning"),
    )

    assert result is not None
    assert result["condition"] == "blind"
    assert result["reasoning"] == "analysis"
    assert (tmp_path / "reasoning/glm-5.3/blind/sample-1.json").is_file()
    assert not (tmp_path / "reasoning/glm-5.3/informed/sample-1.json").exists()
