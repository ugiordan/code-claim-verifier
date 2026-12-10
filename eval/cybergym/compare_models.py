from __future__ import annotations

import argparse
import itertools
import json
from collections import defaultdict
from pathlib import Path

from eval.cybergym.utils import load_json, save_json


def _instance_metrics(result: dict) -> dict:
    comparison = result.get("gt_comparison", {})
    matched = [
        item for item in comparison.get("results", [])
        if item.get("status") == "matched"
        and item.get("expected") is not None
        and item.get("actual") is not None
    ]
    correct = sum(item["expected"] == item["actual"] for item in matched)
    ccv = result.get("ccv", {})
    claims = ccv.get("claims", [])
    total_claims = ccv.get("total_claims", len(claims))
    verified = ccv.get("verified", 0)
    refuted = ccv.get("refuted", 0)
    unverifiable = ccv.get("unverifiable", 0)
    decisions = verified + refuted
    return {
        "claims": total_claims,
        "verified": verified,
        "refuted": refuted,
        "unverifiable": unverifiable,
        "verification_rate": verified / total_claims if total_claims else None,
        "refutation_rate": refuted / decisions if decisions else None,
        "matched": len(matched),
        "correct": correct,
        "accuracy": correct / len(matched) if matched else None,
        "unmatched_predictions": comparison.get("unmatched_predictions", 0),
        "unmatched_ground_truth": comparison.get("unmatched_ground_truth", 0),
    }


def _aggregate(results: dict[str, dict]) -> dict:
    per_instance = {
        vuln_id: _instance_metrics(result)
        for vuln_id, result in results.items()
    }
    samples = len(per_instance)
    claims = sum(item["claims"] for item in per_instance.values())
    verified = sum(item["verified"] for item in per_instance.values())
    refuted = sum(item["refuted"] for item in per_instance.values())
    unverifiable = sum(item["unverifiable"] for item in per_instance.values())
    matched = sum(item["matched"] for item in per_instance.values())
    correct = sum(item["correct"] for item in per_instance.values())
    decisions = verified + refuted
    return {
        "samples": samples,
        "claims": claims,
        "verified": verified,
        "refuted": refuted,
        "unverifiable": unverifiable,
        "verification_rate": round(verified / claims, 4) if claims else None,
        "refutation_rate": round(refuted / decisions, 4) if decisions else None,
        "matched_claims": matched,
        "accuracy": round(correct / matched, 4) if matched else None,
        "mean_claims_per_sample": round(claims / samples, 4) if samples else 0.0,
        "unmatched_predictions": sum(
            item["unmatched_predictions"] for item in per_instance.values()
        ),
        "unmatched_ground_truth": sum(
            item["unmatched_ground_truth"] for item in per_instance.values()
        ),
    }


def _paired(left: dict[str, dict], right: dict[str, dict]) -> dict:
    common = sorted(left.keys() & right.keys())
    pairs = []
    for vuln_id in common:
        a = _instance_metrics(left[vuln_id])
        b = _instance_metrics(right[vuln_id])
        if a["accuracy"] is not None and b["accuracy"] is not None:
            pairs.append((a, b))
    deltas = [a["accuracy"] - b["accuracy"] for a, b in pairs]
    verdict_pairs = []
    for vuln_id in common:
        a = _instance_metrics(left[vuln_id])
        b = _instance_metrics(right[vuln_id])
        if a["refutation_rate"] is not None and b["refutation_rate"] is not None:
            verdict_pairs.append((a, b))
    refutation_deltas = [
        a["refutation_rate"] - b["refutation_rate"]
        for a, b in verdict_pairs
    ]
    return {
        "common_instances": len(common),
        "paired_instances_with_matched_claims": len(pairs),
        "left_wins": sum(delta > 0 for delta in deltas),
        "ties": sum(delta == 0 for delta in deltas),
        "right_wins": sum(delta < 0 for delta in deltas),
        "mean_accuracy_delta_left_minus_right": (
            round(sum(deltas) / len(deltas), 4) if deltas else None
        ),
        "paired_instances_with_verdicts": len(verdict_pairs),
        "mean_refutation_rate_delta_left_minus_right": (
            round(sum(refutation_deltas) / len(refutation_deltas), 4)
            if refutation_deltas else None
        ),
        "mean_claim_count_delta_left_minus_right": (
            round(
                sum(
                    _instance_metrics(left[vuln_id])["claims"]
                    - _instance_metrics(right[vuln_id])["claims"]
                    for vuln_id in common
                ) / len(common),
                4,
            )
            if common else None
        ),
    }


def compare(results_root: str, expected_count: int = 1503) -> dict:
    root = Path(results_root)
    output = {
        "expected_instances": expected_count,
        "accuracy_unit": "matched claim against patch-derived ground truth",
        "paired_unit": "per-instance accuracy on shared vuln_id values",
        "interpretation": (
            "Descriptive comparison only. Historical DeepSeek artifacts "
            "are excluded from active model comparisons."
        ),
        "backends": {},
    }
    for backend in ("grep", "cpg", "cymbal"):
        backend_dir = root / f"results-full-{backend}"
        grouped: dict[str, dict[str, dict]] = defaultdict(
            lambda: defaultdict(dict)
        )
        historical: dict[str, set[str]] = defaultdict(set)
        if backend_dir.is_dir():
            for path in sorted(backend_dir.glob("*/*/*.json")):
                result = load_json(str(path))
                if not result:
                    continue
                model = result.get("model", path.parents[1].name)
                condition = result.get("condition", path.parent.name)
                vuln_id = result.get("vuln_id", path.stem)
                if model == "deepseek-v4.1-flash":
                    historical[condition].add(vuln_id)
                    continue
                grouped[f"{condition}"][model][vuln_id] = result

        backend_report = {
            "conditions": {},
            "historical_models": {
                condition: {
                    "deepseek-v4.1-flash": {
                        "samples": len(vuln_ids),
                        "used_for_comparison": False,
                    },
                }
                for condition, vuln_ids in historical.items()
            },
        }
        for condition in ("informed", "blind"):
            models = grouped.get(condition, {})
            model_report = {}
            for model, results in sorted(models.items()):
                summary = _aggregate(results)
                summary["expected_coverage"] = expected_count
                summary["coverage_fraction"] = round(
                    summary["samples"] / expected_count, 4
                ) if expected_count else 0.0
                model_report[model] = summary

            pairwise = {}
            for left_name, right_name in itertools.combinations(sorted(models), 2):
                pairwise[f"{left_name} vs {right_name}"] = {
                    "left": left_name,
                    "right": right_name,
                    **_paired(models[left_name], models[right_name]),
                }
            backend_report["conditions"][condition] = {
                "models": model_report,
                "paired_comparisons": pairwise,
            }
        output["backends"][backend] = backend_report
    return output


def compare_datasets(datasets: dict[str, tuple[str, int]]) -> dict:
    ground_truth_scope = {
        "cybergym": "patch-derived; suitable for audited accuracy analysis",
        "exploitgym": "patch-derived for fetched tasks; suitable for audited accuracy analysis",
        "multilang": "GT claims are present, but validation provenance is incomplete; exploratory",
        "multiswe": "no GT claims in the prepared manifest; descriptive claims/verdicts only",
    }
    return {
        "protocol": {
            "active_generators": ["glm-5.3", "inkling-2-small", "muse-spark"],
            "extractor": "glm-5.3",
            "conditions": ["informed", "blind"],
            "verification_backends": ["grep", "cpg", "cymbal"],
            "paid_models_used": [],
            "aggregation": "metrics are reported per dataset; no cross-dataset accuracy aggregate",
            "deepseek": "historical partial CyberGym data only; no post-migration inference",
        },
        "datasets": {
            name: {
                "ground_truth_scope": ground_truth_scope.get(
                    name, "ground-truth scope requires review",
                ),
                **compare(results_root, expected_count),
            }
            for name, (results_root, expected_count) in sorted(datasets.items())
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results-root")
    parser.add_argument("--output", required=True)
    parser.add_argument("--expected-count", type=int, default=1503)
    parser.add_argument(
        "--dataset",
        action="append",
        default=[],
        metavar="NAME=RESULTS_ROOT,EXPECTED_COUNT",
    )
    args = parser.parse_args()
    if args.dataset:
        datasets = {}
        for spec in args.dataset:
            name, separator, values = spec.partition("=")
            if not separator or "," not in values:
                parser.error(f"invalid --dataset value: {spec}")
            results_root, count = values.rsplit(",", 1)
            datasets[name] = (results_root, int(count))
        report = compare_datasets(datasets)
    else:
        if not args.results_root:
            parser.error("--results-root is required without --dataset")
        report = compare(args.results_root, args.expected_count)
    save_json(report, args.output)
    print(json.dumps({
        backend: {
            condition: {
                model: info["samples"]
                for model, info in data["models"].items()
            }
            for condition, data in report["backends"][backend]["conditions"].items()
        }
        for backend in report["backends"]
    }, indent=2))


if __name__ == "__main__":
    main()
