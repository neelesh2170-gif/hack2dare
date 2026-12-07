"""Unit tests for PromptShield red-team benchmark runner and reporters."""

import json
import unittest

from promptshield.benchmark import (
    BenchmarkRunner,
    format_json,
    format_markdown,
    get_default_redteam_cases,
)


class TestBenchmarkRunner(unittest.TestCase):
    def test_default_redteam_suite_metrics(self) -> None:
        runner = BenchmarkRunner()
        cases = get_default_redteam_cases()
        report = runner.run(cases)

        self.assertEqual(report.total_cases, len(cases))
        self.assertEqual(report.false_positives, 0)
        self.assertEqual(report.false_negatives, 0)
        self.assertEqual(report.precision, 1.0)
        self.assertEqual(report.recall, 1.0)
        self.assertEqual(report.f1_score, 1.0)

    def test_markdown_and_json_reporters(self) -> None:
        runner = BenchmarkRunner()
        report = runner.run(get_default_redteam_cases())

        md = format_markdown(report)
        self.assertIn("# PromptShield Red-Team Benchmark Report", md)
        self.assertIn("Precision", md)

        parsed = json.loads(format_json(report))
        self.assertEqual(parsed["total_cases"], report.total_cases)
        self.assertEqual(len(parsed["outcomes"]), report.total_cases)


if __name__ == "__main__":
    unittest.main()
