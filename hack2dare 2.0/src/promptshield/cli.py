"""Command-line interface for PromptShield."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence

from promptshield.benchmark import (
    BenchmarkRunner,
    format_json,
    format_markdown,
    get_default_redteam_cases,
    load_cases_from_json,
)
from promptshield.firewall import PromptFirewall


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description="PromptShield LLM security firewall and red-team benchmark CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a single prompt.")
    scan_parser.add_argument("prompt", help="Prompt text to inspect.")

    bench_parser = subparsers.add_parser("benchmark", help="Run red-team benchmark.")
    bench_parser.add_argument(
        "--dataset",
        help="Optional path to a JSON file of attack cases.",
        default=None,
    )
    bench_parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output report format.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    firewall = PromptFirewall()

    if args.command == "scan":
        result = firewall.scan(args.prompt)
        payload = {
            "action": result.action.value,
            "risk_score": result.risk_score,
            "latency_ms": result.latency_ms,
            "detections": [
                {
                    "detector": d.detector,
                    "category": d.category.value,
                    "score": d.score,
                    "reason": d.reason,
                }
                for d in result.detections
            ],
        }
        print(json.dumps(payload, indent=2))
        return 1 if result.is_blocked else 0

    cases = (
        load_cases_from_json(args.dataset)
        if args.dataset
        else get_default_redteam_cases()
    )
    report = BenchmarkRunner(firewall).run(cases)
    print(format_json(report) if args.format == "json" else format_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
