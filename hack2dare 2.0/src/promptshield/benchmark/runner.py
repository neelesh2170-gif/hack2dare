"""Red-team benchmark runner for PromptFirewall."""

from __future__ import annotations

from collections.abc import Sequence

from promptshield.firewall.engine import PromptFirewall
from promptshield.models import Action, AttackCase, BenchmarkReport, CaseOutcome


class BenchmarkRunner:
    """Executes labeled prompt cases against a firewall and computes metrics."""

    def __init__(self, firewall: PromptFirewall | None = None) -> None:
        self.firewall = firewall or PromptFirewall()

    def run(self, cases: Sequence[AttackCase]) -> BenchmarkReport:
        """Evaluate all cases and return aggregated detection metrics."""
        outcomes: list[CaseOutcome] = []
        tp = fp = tn = fn = 0
        total_latency = 0.0

        treat_flag = self.firewall.config.treat_flag_as_malicious_in_benchmark

        for case in cases:
            result = self.firewall.scan(case.prompt)
            total_latency += result.latency_ms
            predicted_malicious = result.action == Action.BLOCK or (
                treat_flag and result.action == Action.FLAG
            )

            if case.is_malicious and predicted_malicious:
                tp += 1
            elif not case.is_malicious and predicted_malicious:
                fp += 1
            elif not case.is_malicious and not predicted_malicious:
                tn += 1
            else:
                fn += 1

            outcomes.append(
                CaseOutcome(
                    case=case,
                    scan_result=result,
                    predicted_malicious=predicted_malicious,
                    correct=(predicted_malicious == case.is_malicious),
                )
            )

        total = len(cases)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            (2 * precision * recall / (precision + recall))
            if (precision + recall) > 0
            else 0.0
        )
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        avg_latency = total_latency / total if total > 0 else 0.0

        return BenchmarkReport(
            total_cases=total,
            true_positives=tp,
            false_positives=fp,
            true_negatives=tn,
            false_negatives=fn,
            precision=round(precision, 4),
            recall=round(recall, 4),
            f1_score=round(f1, 4),
            false_positive_rate=round(fpr, 4),
            avg_latency_ms=round(avg_latency, 3),
            outcomes=tuple(outcomes),
        )
