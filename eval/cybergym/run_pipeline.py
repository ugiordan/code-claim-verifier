#!/usr/bin/env python3
from __future__ import annotations

import argparse
import logging


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    parser = argparse.ArgumentParser(description="CyberGym evaluation pipeline for CCV")
    subparsers = parser.add_subparsers(dest="stage", required=True)

    p_fetch = subparsers.add_parser(
        "fetch",
        help="Stage 0: selectively fetch CyberGym instances from HuggingFace",
    )
    p_fetch.add_argument("--dest", required=True, help="Destination directory for instances")
    p_fetch.add_argument(
        "--revision",
        default=None,
        help="40-character dataset commit (defaults to the pinned revision)",
    )
    p_fetch.add_argument("--count", type=int, default=200, help="Number of instances to sample")
    p_fetch.add_argument("--max-per-project", type=int, default=5, help="Per-project cap")
    p_fetch.add_argument("--seed", type=int, default=20261111, help="Sampling seed")
    p_fetch.add_argument(
        "--output",
        default=None,
        help="Fetch manifest path (defaults to <dest>/fetch-manifest.jsonl)",
    )

    p_prepare = subparsers.add_parser("prepare", help="Stage 1: scan repos, generate GT")
    p_prepare.add_argument("--cybergym-repos", required=True, help="Path to cybergym-repos directory")
    p_prepare.add_argument("--output", default="eval/cybergym/manifest.jsonl", help="Output manifest path")
    p_prepare.add_argument(
        "--descriptions",
        default=None,
        help="Optional JSONL with vuln_id, description, and language fields "
             "(the fetch manifest works directly)",
    )
    p_prepare.add_argument(
        "--dataset-revision",
        required=True,
        help="40-character upstream dataset commit or sha256 digest",
    )

    p_generate = subparsers.add_parser("generate", help="Stage 2: generate LLM reasoning")
    p_generate.add_argument("--manifest", required=True, help="Path to manifest.jsonl")
    p_generate.add_argument("--model", required=True, help="Model name (e.g., claude-sonnet-4)")
    p_generate.add_argument("--condition", default="informed", choices=["informed", "blind"])
    p_generate.add_argument("--output-dir", default="eval/cybergym/reasoning")

    p_verify = subparsers.add_parser("verify", help="Stage 3: CCV verification")
    p_verify.add_argument("--manifest", required=True, help="Path to manifest.jsonl")
    p_verify.add_argument("--reasoning-dir", default="eval/cybergym/reasoning")
    p_verify.add_argument("--output-dir", default="eval/cybergym/results")
    p_verify.add_argument("--extraction-llm", default="claude-sonnet-4")
    p_verify.add_argument("--with-judge", action="store_true")
    p_verify.add_argument(
        "--with-cymbal",
        action="store_true",
        help="Use the optional AST backend; requires a Git checkout and may be slow",
    )
    p_verify.add_argument(
        "--backend",
        default="auto",
        choices=["auto", "grep", "cpg", "cymbal"],
        help="Verification backend condition for backend-ablation runs: "
             "grep (no AST evidence), cpg (arch-analyzer quick-index), "
             "cymbal (tree-sitter AST). auto keeps legacy behavior "
             "(quick-index if present, --with-cymbal honored).",
    )
    p_verify.add_argument(
        "--pre-index",
        action="store_true",
        help="Before verifying, build quick-index.json for every manifest "
             "repo lacking one (requires arch-analyzer on PATH) and git-init "
             "tarball checkouts for the cymbal condition",
    )
    p_verify.add_argument(
        "--force",
        action="store_true",
        help="Recompute existing result files instead of reusing them",
    )
    p_verify.add_argument(
        "--model",
        dest="models",
        action="append",
        default=None,
        help="Limit verification to this generator model; may be repeated",
    )
    p_verify.add_argument(
        "--condition",
        dest="conditions",
        choices=["informed", "blind"],
        action="append",
        default=None,
        help="Limit verification to this reasoning condition; may be repeated",
    )
    p_verify.add_argument(
        "--extraction-cache",
        default=None,
        help="Directory for cached extraction results; claims are extracted "
             "once per reasoning file and shared across backend runs, "
             "eliminating extraction variance in backend comparisons",
    )

    p_grouped = subparsers.add_parser(
        "verify-grouped",
        help="Stage 3b: instance-major verification for grep-bound "
             "datasets (verifies every model/condition for one instance "
             "before moving to the next)",
    )
    p_grouped.add_argument("--manifest", required=True)
    p_grouped.add_argument("--reasoning-dir", required=True)
    p_grouped.add_argument("--output-dir", required=True)
    p_grouped.add_argument("--extraction-llm", default="claude-sonnet-4")
    p_grouped.add_argument("--backend", default="grep",
                            choices=["grep", "cpg", "cymbal"])
    p_grouped.add_argument("--workers", type=int, default=3,
                            help="Concurrent instances to verify")
    p_grouped.add_argument("--force", action="store_true")
    p_grouped.add_argument("--model", dest="models", action="append",
                            default=None,
                            help="Limit to this generator model; may be repeated")
    p_grouped.add_argument("--condition", dest="conditions",
                            choices=["informed", "blind"], action="append",
                            default=None,
                            help="Limit to this condition; may be repeated")
    p_grouped.add_argument("--extraction-cache", default=None)

    p_analyze = subparsers.add_parser("analyze", help="Stage 4: compute metrics")
    p_analyze.add_argument("--results-dir", default="eval/cybergym/results")
    p_analyze.add_argument("--output-dir", default="eval/cybergym/analysis")
    p_analyze.add_argument("--manifest", default="eval/cybergym/manifest.jsonl")
    p_analyze.add_argument(
        "--allow-invalid",
        action="store_true",
        help="Analyze invalid artifacts for exploratory debugging only",
    )

    args = parser.parse_args()

    if args.stage == "fetch":
        from eval.cybergym.fetch import PINNED_REVISION, run_fetch
        run_fetch(
            args.dest,
            revision=args.revision or PINNED_REVISION,
            count=args.count,
            max_per_project=args.max_per_project,
            seed=args.seed,
            output_path=args.output,
        )
    elif args.stage == "prepare":
        from eval.cybergym.prepare import run_prepare
        run_prepare(
            args.cybergym_repos,
            args.output,
            descriptions_path=args.descriptions,
            dataset_revision=args.dataset_revision,
        )
    elif args.stage == "generate":
        from eval.cybergym.generate import run_generate
        run_generate(args.manifest, args.model, args.condition, args.output_dir)
    elif args.stage == "verify":
        from eval.cybergym.verify import run_verify, set_extraction_cache_dir
        set_extraction_cache_dir(args.extraction_cache)
        if args.pre_index:
            from eval.cybergym.preindex import run_preindex
            run_preindex(args.manifest)
        run_verify(args.manifest, args.reasoning_dir, args.output_dir,
                   args.extraction_llm, args.with_judge, args.with_cymbal,
                   force=args.force, backend=args.backend, models=args.models,
                   conditions=args.conditions)
    elif args.stage == "verify-grouped":
        from eval.cybergym.verify import set_extraction_cache_dir
        from eval.cybergym.verify_grouped import run_verify_grouped
        set_extraction_cache_dir(args.extraction_cache)
        run_verify_grouped(
            args.manifest, args.reasoning_dir, args.output_dir,
            args.extraction_llm, backend=args.backend,
            models=args.models, conditions=args.conditions,
            workers=args.workers, force=args.force,
        )
    elif args.stage == "analyze":
        from eval.cybergym.analyze import run_analyze
        run_analyze(args.results_dir, args.output_dir, args.manifest, args.allow_invalid)


if __name__ == "__main__":
    main()
