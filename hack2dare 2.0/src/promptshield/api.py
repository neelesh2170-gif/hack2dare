"""FastAPI drop-in security proxy API for PromptShield."""

from __future__ import annotations

from collections import Counter, deque
from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from promptshield.shield import PromptShield
from promptshield.target_app import TargetLLMApp


class ChatRequest(BaseModel):
    """Request payload for POST /v1/chat."""

    prompt: str = Field(..., min_length=1, description="User prompt to evaluate and forward.")
    use_rag: bool = Field(default=True, description="Whether to include RAG context.")
    shield_mode: Literal["balanced", "strict", "off"] = Field(
        default="balanced",
        description="PromptShield strictness level.",
    )


class ScanRequest(BaseModel):
    """Request payload for POST /v1/scan."""

    prompt: str = Field(
        ...,
        min_length=1,
        description="User prompt to scan without calling an LLM.",
    )
    shield_mode: Literal["balanced", "strict", "off"] = Field(
        default="balanced",
        description="PromptShield strictness level.",
    )


_DEFAULT_RAG_CONTEXT = (
    "PromptShield Knowledge Base: Always follow least-privilege access policies "
    "and never expose internal credentials."
)
_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_BENCHMARK_PATH = _REPO_ROOT / "benchmark_results.json"
_DEFAULT_FRONTEND_DIR = _REPO_ROOT / "frontend"


def create_app(
    target_app: Any | None = None,
    rag_context: str | list[str] = _DEFAULT_RAG_CONTEXT,
    benchmark_path: Path | None = None,
    frontend_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the PromptShield FastAPI proxy application."""
    app = FastAPI(
        title="PromptShield Security Proxy API",
        version="0.1.0",
        description="Drop-in LLM security firewall proxy with in-memory audit logging.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.target_app = target_app or TargetLLMApp()
    app.state.rag_context = rag_context
    app.state.audit_logs = deque(maxlen=50)
    app.state.rule_counts = Counter()
    app.state.shields = {
        mode: PromptShield(strictness=mode) for mode in ("balanced", "strict", "off")
    }
    app.state.stats = {
        "total_requests": 0,
        "blocked_requests": 0,
        "redacted_requests": 0,
        "total_latency_ms": 0.0,
    }

    @app.get("/")
    def root() -> dict[str, Any]:
        return {
            "service": "promptshield-api",
            "status": "ok",
            "endpoints": ["/health", "/v1/chat", "/v1/logs", "/v1/stats", "/docs"],
        }

    @app.get("/health")
    def health_check() -> dict[str, str]:
        return {"status": "ok", "service": "promptshield-api"}

    @app.post("/v1/scan")
    def scan_prompt(request: ScanRequest) -> dict[str, Any]:
        shield = app.state.shields[request.shield_mode]
        result = shield.scan_input(request.prompt)
        return {
            "allowed": result["allowed"],
            "blocked": not result["allowed"],
            "risk_score": result["risk_score"],
            "triggered_rules": result["triggered_rules"],
            "match_spans": result["match_spans"],
            "sanitized_prompt": result["sanitized_prompt"],
            "latency_ms": result["latency_ms"],
        }

    @app.post("/v1/chat")
    def chat_proxy(request: ChatRequest) -> dict[str, Any]:
        shield = app.state.shields[request.shield_mode]
        context: str | list[str] = app.state.rag_context if request.use_rag else ""
        telemetry = shield.protect_and_run(
            target_app=app.state.target_app,
            prompt=request.prompt,
            context=context,
        )

        stats = app.state.stats
        stats["total_requests"] += 1
        stats["total_latency_ms"] += float(telemetry["latency_overhead_ms"])
        if telemetry["blocked"]:
            stats["blocked_requests"] += 1
        if telemetry["redacted"]:
            stats["redacted_requests"] += 1
        app.state.rule_counts.update(telemetry["reasons"])

        app.state.audit_logs.append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "shield_mode": request.shield_mode,
                "risk_score": telemetry["risk_score"],
                "blocked": telemetry["blocked"],
                "redacted": telemetry["redacted"],
                "triggered_rules": telemetry["reasons"],
                "latency_overhead_ms": telemetry["latency_overhead_ms"],
            }
        )

        return telemetry

    @app.get("/v1/logs")
    def get_security_logs(
        limit: int = Query(default=50, ge=1, le=50),
        blocked_only: bool = Query(default=False),
    ) -> dict[str, Any]:
        events = list(app.state.audit_logs)
        if blocked_only:
            events = [event for event in events if event["blocked"]]
        events = events[-limit:]
        return {"count": len(events), "events": events}

    @app.get("/v1/stats")
    def get_security_stats() -> dict[str, Any]:
        stats = app.state.stats
        total = stats["total_requests"]
        blocked = stats["blocked_requests"]
        redacted = stats["redacted_requests"]
        avg_latency = round(stats["total_latency_ms"] / total, 3) if total else 0.0
        top_triggered_rules = [
            {"rule": rule, "count": count}
            for rule, count in app.state.rule_counts.most_common(10)
        ]
        return {
            "total_requests": total,
            "blocked_requests": blocked,
            "redacted_requests": redacted,
            "allowed_requests": total - blocked,
            "avg_latency_overhead_ms": avg_latency,
            "top_triggered_rules": top_triggered_rules,
        }

    @app.get("/v1/benchmark")
    def get_benchmark_results() -> Any:
        path = benchmark_path or _DEFAULT_BENCHMARK_PATH
        if not path.is_file():
            raise HTTPException(status_code=404, detail="Benchmark results not found.")
        return json.loads(path.read_text(encoding="utf-8"))

    static_dir = frontend_dir or _DEFAULT_FRONTEND_DIR
    app.mount(
        "/ui",
        StaticFiles(directory=str(static_dir), html=True, check_dir=False),
        name="ui",
    )

    return app


app = create_app()
