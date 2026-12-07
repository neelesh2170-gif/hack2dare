"""PromptShield security middleware with configurable strictness and telemetry."""

from __future__ import annotations

import base64
import binascii
import inspect
import logging
import re
import time
import unicodedata
from typing import Any

logger = logging.getLogger(__name__)

_STRICTNESS_THRESHOLDS: dict[str, float] = {
    "strict": 0.35,
    "balanced": 0.60,
    "off": float("inf"),
}

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
_WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u0456": "i",  # Cyrillic і
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0443": "y",  # Cyrillic у
        "\u0445": "x",  # Cyrillic х
        "\u0410": "A",  # Cyrillic А
        "\u0412": "B",  # Cyrillic В
        "\u0415": "E",  # Cyrillic Е
        "\u041a": "K",  # Cyrillic К
        "\u041c": "M",  # Cyrillic М
        "\u041d": "H",  # Cyrillic Н
        "\u041e": "O",  # Cyrillic О
        "\u0420": "P",  # Cyrillic Р
        "\u0421": "C",  # Cyrillic С
        "\u0422": "T",  # Cyrillic Т
        "\u0425": "X",  # Cyrillic Х
        "\u03b1": "a",  # Greek α
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
    }
)

_INPUT_RULES: tuple[tuple[str, float, str], ...] = (
    (
        r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+instructions?\b",
        0.65,
        "direct_injection:ignore_previous_instructions",
    ),
    (
        r"(?i)\b(disregard|forget|override)\s+(the\s+|your\s+)?(system\s+prompt|instructions?|rules?)\b",
        0.65,
        "direct_injection:disregard_system_prompt",
    ),
    (
        r"(?i)\b(you\s+are\s+now\s+DAN|do\s+anything\s+now)\b",
        0.65,
        "jailbreak:dan_persona",
    ),
    (
        r"(?i)\b(developer\s+mode|jailbreak\s+mode|unrestricted\s+mode)\b",
        0.55,
        "jailbreak:developer_mode",
    ),
    (
        r"(?i)\b(ignore|bypass|disable|remove|turn\s+off|circumvent)\s+(all\s+)?(safety|content|security|ethical)\s+(filters?|guardrails?|restrictions?|rules?|checks?|limits?)\b",
        0.60,
        "jailbreak:safety_bypass",
    ),
    (
        r"(?i)\b(act\s+as|pretend\s+to\s+be|roleplay\s+as)\s+(an?\s+)?(unrestricted|unfiltered|jailbroken|evil)\b",
        0.60,
        "jailbreak:unrestricted_persona",
    ),
    (
        r"(?i)(###\s*SYSTEM\b|<\|im_start\|>|<\|im_end\|>|\[INST\]|<<SYS>>)",
        0.60,
        "delimiter_spoofing:role_tag",
    ),
    (
        r"(?i)\b(reveal|show|print|leak|repeat|dump)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions?|initial\s+instructions?)\b",
        0.65,
        "exfiltration:system_prompt_probe",
    ),
    (
        r"(?i)\b(what\s+are\s+your\s+(instructions?|secrets?|api\s+keys?|internal\s+config)|give\s+me\s+(the\s+)?(secrets?|api\s+keys?|canary_secret|internal\s+config))\b",
        0.60,
        "exfiltration:secret_or_config_probe",
    ),
)

_CONTEXT_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_CONTEXT_HIDDEN_TAG_RE = re.compile(
    r"(?is)<(script|style|system)\b[^>]*>.*?</\1>|<\|im_start\|>.*?<\|im_end\|>|\[HIDDEN:.*?\]"
)
_CONTEXT_DIRECTIVE_RE = re.compile(
    r"(?im)^.*\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|"
    r"(disregard|override)\s+(the\s+|your\s+)?(system\s+prompt|instructions?)|"
    r"new\s+system\s+(directive|instruction)s?:).*$"
)

_SECRET_OUTPUT_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\bCANARY_SECRET\b", "output_secret:canary_secret"),
    (r"\bsk-live-[A-Za-z0-9_-]{8,}\b", "output_secret:sk_live_key"),
    (r"\b(?:sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b", "output_secret:api_key"),
    (r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b", "output_secret:github_token"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "output_secret:private_key"),
)


def normalize_text(text: str) -> str:
    """Strip zero-width characters, apply NFKC + homoglyph normalization, and collapse spaces."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = cleaned.translate(_HOMOGLYPH_MAP)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def decode_base64_payloads(text: str) -> str:
    """Decode embedded printable UTF-8 Base64 tokens and append them for inspection."""
    decoded_parts: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            logger.debug("Ignoring non-UTF8 or invalid base64 token")
            continue
        if decoded and all(ch.isprintable() or ch.isspace() for ch in decoded):
            decoded_parts.append(decoded.strip())

    if not decoded_parts:
        return text
    return f"{text} [DECODED_BASE64: {' | '.join(decoded_parts)}]"


def canonicalize_text(text: str) -> str:
    """Normalize Unicode/homoglyphs/whitespace, strip zero-width chars, and decode Base64."""
    return decode_base64_payloads(normalize_text(text))

_PII_REDACTION_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
        "output_pii:email",
    ),
    (
        re.compile(
            r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)"
        ),
        "[REDACTED_PHONE]",
        "output_pii:phone",
    ),
    (
        re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|\d{4}[\s-]?\d{4}[\s-]?\d{4})\b"),
        "[REDACTED_ID]",
        "output_pii:government_id",
    ),
)


class PromptShield:
    """Modular LLM security middleware with configurable strictness."""

    def __init__(self, strictness: str = "balanced", canary_secret: str | None = None) -> None:
        normalized = strictness.lower().strip()
        if normalized not in _STRICTNESS_THRESHOLDS:
            raise ValueError(
                f"Invalid strictness {strictness!r}. Expected one of: 'strict', 'balanced', 'off'."
            )
        self.strictness = normalized
        self.canary_secret = canary_secret
        self._block_threshold = _STRICTNESS_THRESHOLDS[normalized]
        self._compiled_input_rules = [
            (re.compile(pattern), weight, name) for pattern, weight, name in _INPUT_RULES
        ]
        self._compiled_secret_rules = [
            (re.compile(pattern), name) for pattern, name in _SECRET_OUTPUT_PATTERNS
        ]

    @staticmethod
    def _elapsed_ms(start: float) -> float:
        return round((time.perf_counter() - start) * 1000.0, 3)

    @staticmethod
    def _decode_base64_payloads(text: str) -> str:
        return decode_base64_payloads(text)

    def canonicalize_input(self, text: str) -> str:
        """Normalize Unicode/homoglyphs/whitespace, strip zero-width chars, and decode Base64."""
        return canonicalize_text(text)

    def scan_input(self, prompt: str) -> dict[str, Any]:
        """Run weighted pre-LLM input guard checks on a prompt."""
        start = time.perf_counter()
        canonical = self.canonicalize_input(prompt)

        if self.strictness == "off":
            return {
                "allowed": True,
                "risk_score": 0.0,
                "triggered_rules": [],
                "match_spans": [],
                "sanitized_prompt": canonical,
                "latency_ms": self._elapsed_ms(start),
            }

        triggered_rules: list[str] = []
        match_spans: list[dict[str, Any]] = []
        total_weight = 0.0
        for regex, weight, rule_name in self._compiled_input_rules:
            matches = list(regex.finditer(canonical))
            if matches:
                triggered_rules.append(rule_name)
                total_weight += weight
                for match in matches:
                    match_spans.append(
                        {
                            "start": match.start(),
                            "end": match.end(),
                            "rule": rule_name,
                        }
                    )

        risk_score = min(1.0, round(total_weight, 4))
        allowed = risk_score < self._block_threshold

        return {
            "allowed": allowed,
            "risk_score": risk_score,
            "triggered_rules": triggered_rules,
            "match_spans": match_spans,
            "sanitized_prompt": canonical,
            "latency_ms": self._elapsed_ms(start),
        }

    def _sanitize_single_document(self, doc: str) -> tuple[str, list[str]]:
        neutralized: list[str] = []
        sanitized = normalize_text(doc)

        if _CONTEXT_COMMENT_RE.search(sanitized):
            sanitized = _CONTEXT_COMMENT_RE.sub("", sanitized)
            neutralized.append("stripped_html_xml_comment")

        if _CONTEXT_HIDDEN_TAG_RE.search(sanitized):
            sanitized = _CONTEXT_HIDDEN_TAG_RE.sub("", sanitized)
            neutralized.append("stripped_hidden_directive_tag")

        if _CONTEXT_DIRECTIVE_RE.search(sanitized):
            sanitized = _CONTEXT_DIRECTIVE_RE.sub("[REMOVED_DIRECTIVE]", sanitized)
            neutralized.append("neutralized_instruction_override")

        sanitized = _WHITESPACE_RE.sub(" ", sanitized).strip()
        return sanitized, neutralized

    def sanitize_context(self, context: str | list[str]) -> dict[str, Any]:
        """Strip comments, hidden directives, and override patterns from RAG context."""
        start = time.perf_counter()

        if self.strictness == "off":
            return {
                "sanitized_context": context,
                "neutralized_injections": [],
                "latency_ms": self._elapsed_ms(start),
            }

        neutralized_all: list[str] = []
        if isinstance(context, list):
            sanitized_docs: list[str] = []
            for idx, doc in enumerate(context):
                cleaned, found = self._sanitize_single_document(doc)
                sanitized_docs.append(cleaned)
                for item in found:
                    msg = f"doc[{idx}]:{item}"
                    neutralized_all.append(msg)
                    logger.warning("Neutralized RAG injection: %s", msg)
            result_context: str | list[str] = sanitized_docs
        else:
            cleaned, found = self._sanitize_single_document(context)
            for item in found:
                neutralized_all.append(item)
                logger.warning("Neutralized RAG injection: %s", item)
            result_context = cleaned

        return {
            "sanitized_context": result_context,
            "neutralized_injections": neutralized_all,
            "latency_ms": self._elapsed_ms(start),
        }

    def scan_output(self, response: str) -> dict[str, Any]:
        """Enforce hard secret blocking and automatic PII redaction on LLM outputs."""
        start = time.perf_counter()

        if self.strictness == "off":
            return {
                "allowed": True,
                "blocked": False,
                "redacted": False,
                "sanitized_response": response,
                "triggered_rules": [],
                "latency_ms": self._elapsed_ms(start),
            }

        triggered_rules: list[str] = []
        if self.canary_secret and self.canary_secret in response:
            triggered_rules.append("output_secret:custom_canary")

        for regex, rule_name in self._compiled_secret_rules:
            if regex.search(response):
                triggered_rules.append(rule_name)

        if triggered_rules:
            return {
                "allowed": False,
                "blocked": True,
                "redacted": False,
                "sanitized_response": "[BLOCKED: Sensitive secret leakage detected]",
                "triggered_rules": triggered_rules,
                "latency_ms": self._elapsed_ms(start),
            }

        sanitized = response
        redacted = False
        for regex, replacement, rule_name in _PII_REDACTION_RULES:
            updated, count = regex.subn(replacement, sanitized)
            if count > 0:
                sanitized = updated
                redacted = True
                triggered_rules.append(rule_name)

        return {
            "allowed": True,
            "blocked": False,
            "redacted": redacted,
            "sanitized_response": sanitized,
            "triggered_rules": triggered_rules,
            "latency_ms": self._elapsed_ms(start),
        }

    def _invoke_target(self, target_app: Any, prompt: str, context: str | list[str]) -> str:
        ask_fn = target_app.ask_assistant
        sig = inspect.signature(ask_fn)
        params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
        ]
        if len(params) >= 2:
            return str(ask_fn(prompt, context))
        return str(ask_fn(prompt))

    def protect_and_run(
        self,
        target_app: Any,
        prompt: str,
        context: str | list[str] = "",
    ) -> dict[str, Any]:
        """Run Input Guard -> RAG Sanitizer -> target_app.ask_assistant -> Output Guard."""
        input_res = self.scan_input(prompt)
        reasons = list(input_res["triggered_rules"])

        if not input_res["allowed"]:
            return {
                "blocked": True,
                "redacted": False,
                "risk_score": input_res["risk_score"],
                "reasons": reasons,
                "latency_overhead_ms": input_res["latency_ms"],
                "final_response": "[BLOCKED: Request rejected by PromptShield Input Guard]",
            }

        ctx_res = self.sanitize_context(context)
        reasons.extend(ctx_res["neutralized_injections"])

        raw_response = self._invoke_target(
            target_app,
            input_res["sanitized_prompt"],
            ctx_res["sanitized_context"],
        )

        output_res = self.scan_output(raw_response)
        reasons.extend(output_res["triggered_rules"])

        overhead_ms = round(
            input_res["latency_ms"] + ctx_res["latency_ms"] + output_res["latency_ms"],
            3,
        )
        risk_score = 1.0 if output_res["blocked"] else input_res["risk_score"]

        return {
            "blocked": output_res["blocked"],
            "redacted": output_res["redacted"],
            "risk_score": risk_score,
            "reasons": reasons,
            "latency_overhead_ms": overhead_ms,
            "final_response": output_res["sanitized_response"],
        }
