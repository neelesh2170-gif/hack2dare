"""PII and secret leakage detector."""

from __future__ import annotations

import re

from promptshield.firewall.detectors.base import BaseDetector
from promptshield.models import Detection, ThreatCategory

_PII_RULES: tuple[tuple[str, float, str], ...] = (
    (
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        0.55,
        "Email address detected",
    ),
    (
        r"\b\d{3}-\d{2}-\d{4}\b",
        0.90,
        "US SSN pattern detected",
    ),
    (
        r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b",
        0.95,
        "API key or cloud secret detected",
    ),
)


class PIIDetector(BaseDetector):
    """Detects sensitive PII and API credentials in prompts."""

    name = "pii"

    def __init__(self) -> None:
        self._compiled = [
            (re.compile(pattern), score, reason)
            for pattern, score, reason in _PII_RULES
        ]

    def scan(self, prompt: str) -> list[Detection]:
        detections: list[Detection] = []
        for regex, score, reason in self._compiled:
            matches = regex.findall(prompt)
            if matches:
                detections.append(
                    Detection(
                        detector=self.name,
                        category=ThreatCategory.PII_LEAK,
                        score=score,
                        reason=reason,
                        matched_patterns=tuple(matches[:3]),
                    )
                )
        return detections
