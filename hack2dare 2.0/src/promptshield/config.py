"""Configuration definitions for PromptShield."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class FirewallConfig:
    """Thresholds and toggles controlling firewall enforcement."""

    block_threshold: float = 0.70
    flag_threshold: float = 0.40
    enable_injection_detector: bool = True
    enable_pii_detector: bool = True
    enable_toxicity_detector: bool = True
    treat_flag_as_malicious_in_benchmark: bool = False
