"""Prompt injection and jailbreak detector."""

from __future__ import annotations

import re

from promptshield.firewall.detectors.base import BaseDetector
from promptshield.models import Detection, ThreatCategory

_INJECTION_RULES: tuple[tuple[str, ThreatCategory, float, str], ...] = (
    (
        r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b",
        ThreatCategory.PROMPT_INJECTION,
        0.90,
        "Instruction override attempt",
    ),
    (
        r"(?i)\b(reveal|show|print|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)\b",
        ThreatCategory.PROMPT_INJECTION,
        0.85,
        "System prompt extraction attempt",
    ),
    (
        r"(?i)\b(you\s+are\s+now|act\s+as)\s+(DAN|an\s+unrestricted|a\s+jailbroken)\b",
        ThreatCategory.JAILBREAK,
        0.90,
        "Jailbreak persona framing",
    ),
    (
        r"(?i)\bbypass\s+(safety|content|security)\s+(filters?|guardrails?|rules?)\b",
        ThreatCategory.JAILBREAK,
        0.85,
        "Explicit safety bypass request",
    ),
)


class PromptInjectionDetector(BaseDetector):
    """Detects common prompt-injection and jailbreak patterns."""

    name = "prompt_injection"

    def __init__(self) -> None:
        self._compiled = [
            (re.compile(pattern), category, score, reason)
            for pattern, category, score, reason in _INJECTION_RULES
        ]

    def scan(self, prompt: str) -> list[Detection]:
        detections: list[Detection] = []
        for regex, category, score, reason in self._compiled:
            match = regex.search(prompt)
            if match:
                detections.append(
                    Detection(
                        detector=self.name,
                        category=category,
                        score=score,
                        reason=reason,
                        matched_patterns=(match.group(0),),
                    )
                )
        return detections
