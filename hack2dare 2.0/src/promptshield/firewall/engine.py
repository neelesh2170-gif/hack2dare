"""Core LLM security firewall engine."""

from __future__ import annotations

import time
from collections.abc import Sequence

from promptshield.config import FirewallConfig
from promptshield.firewall.detectors import (
    BaseDetector,
    PIIDetector,
    PromptInjectionDetector,
    ToxicityDetector,
)
from promptshield.models import Action, Detection, ScanResult
from promptshield.shield import canonicalize_text


class PromptFirewall:
    """Evaluates prompts across configured security detectors."""

    def __init__(
        self,
        config: FirewallConfig | None = None,
        detectors: Sequence[BaseDetector] | None = None,
    ) -> None:
        self.config = config or FirewallConfig()
        self.detectors: list[BaseDetector] = (
            list(detectors) if detectors is not None else self._build_default_detectors()
        )

    def _build_default_detectors(self) -> list[BaseDetector]:
        detectors: list[BaseDetector] = []
        if self.config.enable_injection_detector:
            detectors.append(PromptInjectionDetector())
        if self.config.enable_pii_detector:
            detectors.append(PIIDetector())
        if self.config.enable_toxicity_detector:
            detectors.append(ToxicityDetector())
        return detectors

    def scan(self, prompt: str) -> ScanResult:
        """Scan an input prompt and return an enforcement decision."""
        start = time.perf_counter()
        canonical_prompt = canonicalize_text(prompt)
        detections: list[Detection] = []
        for detector in self.detectors:
            detections.extend(detector.scan(canonical_prompt))

        risk_score = max((d.score for d in detections), default=0.0)
        action = self._decide_action(risk_score)
        latency_ms = (time.perf_counter() - start) * 1000.0

        return ScanResult(
            action=action,
            risk_score=risk_score,
            detections=tuple(detections),
            latency_ms=round(latency_ms, 3),
        )

    def _decide_action(self, risk_score: float) -> Action:
        if risk_score >= self.config.block_threshold:
            return Action.BLOCK
        if risk_score >= self.config.flag_threshold:
            return Action.FLAG
        return Action.ALLOW
