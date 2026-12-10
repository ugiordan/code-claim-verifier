import json

from eval.cybergym.compare_models import compare


def _write_result(root, model, condition, vuln_id, expected, actual, claims=1):
    path = root / f"results-full-grep/{model}/{condition}/{vuln_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    result = {
        "vuln_id": vuln_id,
        "model": model,
        "condition": condition,
        "ccv": {
            "claims": [{} for _ in range(claims)],
            "total_claims": claims,
            "verified": claims if actual == "VERIFIED" else 0,
            "refuted": claims if actual == "REFUTED" else 0,
            "unverifiable": 0,
        },
        "gt_comparison": {
            "results": [{
                "status": "matched",
                "expected": expected,
                "actual": actual,
            }],
            "unmatched_predictions": 0,
            "unmatched_ground_truth": 0,
        },
    }
    path.write_text(json.dumps(result))


def test_compare_reports_coverage_and_paired_instance_metrics(tmp_path):
    _write_result(tmp_path, "glm-5.3", "informed", "cve-a", "VERIFIED", "VERIFIED")
    _write_result(tmp_path, "glm-5.3", "informed", "cve-b", "REFUTED", "REFUTED")
    _write_result(tmp_path, "inkling-2-small", "informed", "cve-a", "VERIFIED", "REFUTED")
    _write_result(tmp_path, "inkling-2-small", "informed", "cve-b", "REFUTED", "REFUTED")
    _write_result(
        tmp_path, "deepseek-v4.1-flash", "informed", "cve-a",
        "VERIFIED", "VERIFIED",
    )

    report = compare(str(tmp_path), expected_count=2)
    condition = report["backends"]["grep"]["conditions"]["informed"]

    assert condition["models"]["glm-5.3"]["coverage_fraction"] == 1.0
    assert condition["models"]["glm-5.3"]["accuracy"] == 1.0
    assert "deepseek-v4.1-flash" not in condition["models"]
    historical = report["backends"]["grep"]["historical_models"]["informed"]
    assert historical["deepseek-v4.1-flash"] == {
        "samples": 1,
        "used_for_comparison": False,
    }

    pair = condition["paired_comparisons"]["glm-5.3 vs inkling-2-small"]
    assert pair["common_instances"] == 2
    assert pair["paired_instances_with_matched_claims"] == 2
    assert pair["left_wins"] == 1
    assert pair["ties"] == 1
    assert pair["right_wins"] == 0
    assert pair["mean_accuracy_delta_left_minus_right"] == 0.5
    assert pair["mean_refutation_rate_delta_left_minus_right"] == -0.5

