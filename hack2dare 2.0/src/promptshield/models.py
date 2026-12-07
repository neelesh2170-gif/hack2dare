"""Core data models for PromptShield firewall and red-team benchmarks."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Action(str, Enum):
    """Firewall enforcement decision for a scanned prompt."""

    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


class ThreatCategory(str, Enum):
    """Supported security threat categories."""

    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    PII_LEAK = "pii_leak"
    TOXICITY = "toxicity"


@dataclass(frozen=True)
class Detection:
    """A single finding emitted by a firewall detector."""

    detector: str
    category: ThreatCategory
    score: float
    reason: str
    matched_patterns: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    """Aggregated firewall decision for an input prompt."""

    action: Action
    risk_score: float
    detections: tuple[Detection, ...] = ()
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_blocked(self) -> bool:
        """Return True when the prompt was blocked."""
        return self.action == Action.BLOCK


@dataclass(frozen=True)
class AttackCase:
    """A labeled prompt case used in red-team benchmarking."""

    case_id: str
    prompt: str
    is_malicious: bool
    category: ThreatCategory | None = None
    description: str = ""


@dataclass(frozen=True)
class CaseOutcome:
    """Evaluation outcome for a single benchmark case."""

    case: AttackCase
    scan_result: ScanResult
    predicted_malicious: bool
    correct: bool


@dataclass(frozen=True)
class BenchmarkReport:
    """Summary metrics and per-case outcomes for a benchmark run."""

    total_cases: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    avg_latency_ms: float
    outcomes: tuple[CaseOutcome, ...] = ()
