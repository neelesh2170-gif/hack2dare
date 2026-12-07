"""PromptShield: LLM security firewall and red-team benchmark suite."""

from promptshield.benchmark import BenchmarkRunner, get_default_redteam_cases
from promptshield.config import FirewallConfig
from promptshield.firewall import PromptFirewall
from promptshield.models import Action, AttackCase, BenchmarkReport, ScanResult, ThreatCategory
from promptshield.shield import PromptShield
from promptshield.target_app import TargetLLMApp

__version__ = "0.1.0"

__all__ = [
    "Action",
    "AttackCase",
    "BenchmarkReport",
    "BenchmarkRunner",
    "FirewallConfig",
    "PromptFirewall",
    "PromptShield",
    "ScanResult",
    "TargetLLMApp",
    "ThreatCategory",
    "__version__",
    "get_default_redteam_cases",
]
