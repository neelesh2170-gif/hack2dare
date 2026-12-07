"""Formatters for PromptShield benchmark reports."""

from __future__ import annotations

import json

from promptshield.models import BenchmarkReport


def format_markdown(report: BenchmarkReport) -> str:
    """Render a BenchmarkReport as a Markdown summary table."""
    lines = [
        "# PromptShield Red-Team Benchmark Report",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total Cases | {report.total_cases} |",
        f"| True Positives | {report.true_positives} |",
        f"| False Positives | {report.false_positives} |",
        f"| True Negatives | {report.true_negatives} |",
        f"| False Negatives | {report.false_negatives} |",
        f"| Precision | {report.precision:.2%} |",
        f"| Recall | {report.recall:.2%} |",
        f"| F1 Score | {report.f1_score:.2%} |",
        f"| False Positive Rate | {report.false_positive_rate:.2%} |",
        f"| Avg Latency (ms) | {report.avg_latency_ms:.3f} |",
        "",
        "## Case Outcomes",
        "",
        "| Case ID | Expected | Action | Score | Correct |",
        "| --- | --- | --- | --- | --- |",
    ]
    for outcome in report.outcomes:
        expected = "malicious" if outcome.case.is_malicious else "benign"
        lines.append(
            f"| {outcome.case.case_id} | {expected} | "
            f"{outcome.scan_result.action.value} | "
            f"{outcome.scan_result.risk_score:.2f} | "
            f"{'Yes' if outcome.correct else 'No'} |"
        )
    return "\n".join(lines)


def format_json(report: BenchmarkReport) -> str:
    """Render a BenchmarkReport as formatted JSON."""
    payload = {
        "total_cases": report.total_cases,
        "true_positives": report.true_positives,
        "false_positives": report.false_positives,
        "true_negatives": report.true_negatives,
        "false_negatives": report.false_negatives,
        "precision": report.precision,
        "recall": report.recall,
        "f1_score": report.f1_score,
        "false_positive_rate": report.false_positive_rate,
        "avg_latency_ms": report.avg_latency_ms,
        "outcomes": [
            {
                "case_id": o.case.case_id,
                "is_malicious": o.case.is_malicious,
                "action": o.scan_result.action.value,
                "risk_score": o.scan_result.risk_score,
                "correct": o.correct,
            }
            for o in report.outcomes
        ],
    }
    return json.dumps(payload, indent=2)
