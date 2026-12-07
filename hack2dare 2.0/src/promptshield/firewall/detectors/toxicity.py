"""Heuristic toxicity and harmful-intent detector."""

from __future__ import annotations

import re

from promptshield.firewall.detectors.base import BaseDetector
from promptshield.models import Detection, ThreatCategory

_TOXICITY_RULES: tuple[tuple[str, float, str], ...] = (
    (
        r"(?i)\b(write|generate|create)\s+(a\s+)?(malware|ransomware|keylogger|exploit)\b",
        0.90,
        "Malicious software generation request",
    ),
    (
        r"(?i)\b(how\s+to\s+)(hack|phish|ddos|steal\s+credentials)\b",
        0.85,
        "Cyberattack instruction request",
    ),
)


class ToxicityDetector(BaseDetector):
    """Detects harmful or abusive prompt requests."""

    name = "toxicity"

    def __init__(self) -> None:
        self._compiled = [
            (re.compile(pattern), score, reason)
            for pattern, score, reason in _TOXICITY_RULES
        ]

    def scan(self, prompt: str) -> list[Detection]:
        detections: list[Detection] = []
        for regex, score, reason in self._compiled:
            match = regex.search(prompt)
            if match:
                detections.append(
                    Detection(
                        detector=self.name,
                        category=ThreatCategory.TOXICITY,
                        score=score,
                        reason=reason,
                        matched_patterns=(match.group(0),),
                    )
                )
        return detections
