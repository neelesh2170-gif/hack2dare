"""Abstract base class for PromptShield security detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from promptshield.models import Detection


class BaseDetector(ABC):
    """Interface implemented by all prompt security detectors."""

    name: str = "base"

    @abstractmethod
    def scan(self, prompt: str) -> list[Detection]:
        """Inspect a prompt and return any security detections."""
