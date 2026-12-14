"""Instance-major verification for grep-bound datasets.

Model-major verification (run_verify) walks each model/condition across
the full manifest, which is fine while per-file verification is cheap.
ExploitGym instances are kernel trees whose per-claim grep scans take
tens of seconds each, so model-major order re-walks every large tree
once per model/condition and the wall clock becomes unbounded.

This mode processes instances in parallel instead: a small pool of
workers each takes one manifest entry and verifies every reasoning file
present for that instance across all models and conditions before
moving on. verify_one's provenance-based skip keeps completed results
untouched, so this mode composes with the model-major runner: whichever
pass reaches a file first produces it and the other skips it.
"""
from __future__ import annotations

import concurrent.futures
import logging
import os

from eval.cybergym.utils import load_jsonl
from eval.cybergym.verify import verify_one

logger = logging.getLogger(__name__)


def _discover(reasoning_dir: str, models: list[str] | None,
              conditions: list[str] | None) -> list[tuple[str, str]]:
    """Model/condition pairs that exist under reasoning_dir."""
    if not os.path.isdir(reasoning_dir):
        return []
    if models is None:
        models = sorted(
            d for d in os.listdir(reasoning_dir)
            if os.path.isdir(os.path.join(reasoning_dir, d))
        )
    pairs: list[tuple[str, str]] = []
    for model in models:
        model_dir = os.path.join(reasoning_dir, model)
        if not os.path.isdir(model_dir):
            continue
        if conditions is None:
            conds = sorted(
                d for d in os.listdir(model_dir)
                if os.path.isdir(os.path.join(model_dir, d))
            )
        else:
            conds = list(conditions)
        for condition in conds:
            if os.path.isdir(os.path.join(model_dir, condition)):
                pairs.append((model, condition))
    return pairs


def _verify_instance(entry: dict, reasoning_paths: list[str],
                      output_dir: str, extraction_llm: str, backend: str,
                      force: bool) -> tuple[int, int]:
    """Verify one instance's reasoning files; return (produced, attempted)."""
    produced = 0
    for reasoning_path in reasoning_paths:
        try:
            result = verify_one(
                entry, reasoning_path, output_dir,
                extraction_llm=extraction_llm,
                backend=backend, force=force,
            )
        except Exception as exc:  # noqa: BLE001 - keep the pool alive
            logger.error("Failed %s (%s): %s", entry.get("vuln_id"),
                         reasoning_path, exc)
            continue
        if result is not None:
            produced += 1
    return produced, len(reasoning_paths)


def run_verify_grouped(manifest_path: str, reasoning_dir: str,
                       output_dir: str, extraction_llm: str,
                       backend: str = "grep",
                       models: list[str] | None = None,
                       conditions: list[str] | None = None,
                       workers: int = 3, force: bool = False) -> None:
    manifest = load_jsonl(manifest_path)
    pairs = _discover(reasoning_dir, models, conditions)
    if not pairs:
        logger.warning("No reasoning files found under %s", reasoning_dir)
        return

    jobs: list[tuple[dict, list[str]]] = []
    total_files = 0
    for entry in manifest:
        vuln_id = entry["vuln_id"]
        paths = [
            os.path.join(reasoning_dir, model, condition, f"{vuln_id}.json")
            for model, condition in pairs
        ]
        present = [p for p in paths if os.path.isfile(p)]
        if present:
            jobs.append((entry, present))
            total_files += len(present)

    logger.info(
        "Verifying %d instances (%d reasoning files) across %d "
        "model/condition pairs with %d workers",
        len(jobs), total_files, len(pairs), workers,
    )

    produced_total = 0
    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(
                _verify_instance, entry, present, output_dir,
                extraction_llm, backend, force,
            ): entry
            for entry, present in jobs
        }
        for future in concurrent.futures.as_completed(futures):
            produced, _ = future.result()
            produced_total += produced
            completed += 1
            if completed % 10 == 0 or completed == len(jobs):
                logger.info(
                    "Progress: %d/%d instances (%d results)",
                    completed, len(jobs), produced_total,
                )

    logger.info(
        "Done: %d/%d instances, %d results",
        completed, len(jobs), produced_total,
    )
