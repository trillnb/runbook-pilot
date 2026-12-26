"""Phase 4 unit tests for LLM adapters, cost estimation, JSON repair, and Ollama warnings."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from runbook_pilot.config import Settings
from runbook_pilot.graph.llm import (
    AnthropicProvider,
    GeminiProvider,
    OllamaProvider,
    OpenAIProvider,
    ReplayLLM,
    _estimate_cost,
    _parse_with_repair,
    _PlanPayload,
    build_llm_provider,
)


def test_build_llm_provider_defaults_to_replay_and_requires_live_keys() -> None:
    default_llm = build_llm_provider(Settings(_env_file=None))
    assert isinstance(default_llm, ReplayLLM)
    assert default_llm.name == "replay"

    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        build_llm_provider(
            Settings(_env_file=None, mode="live", llm_provider="gemini", gemini_api_key=None)
        )
    with pytest.raises(RuntimeError, match="OPENAI_API_KEY"):
        build_llm_provider(
            Settings(_env_file=None, mode="live", llm_provider="openai", openai_api_key=None)
        )
    with pytest.raises(RuntimeError, match="ANTHROPIC_API_KEY"):
        build_llm_provider(
            Settings(_env_file=None, mode="live", llm_provider="anthropic", anthropic_api_key=None)
        )

    gem = build_llm_provider(
        Settings(
            _env_file=None,
            mode="live",
            llm_provider="gemini",
            llm_model="gemini-2.5-flash",
            gemini_api_key=SecretStr("fake-key"),
        )
    )
    assert isinstance(gem, GeminiProvider)
    assert gem.name == "gemini"
    assert gem.model == "gemini-2.5-flash"

    oai = build_llm_provider(
        Settings(
            _env_file=None,
            mode="live",
            llm_provider="openai",
            llm_model="gpt-4o-mini",
            openai_api_key=SecretStr("fake-key"),
        )
    )
    assert isinstance(oai, OpenAIProvider)

    ant = build_llm_provider(
        Settings(
            _env_file=None,
            mode="live",
            llm_provider="anthropic",
            llm_model="claude-3-5-haiku-latest",
            anthropic_api_key=SecretStr("fake-key"),
        )
    )
    assert isinstance(ant, AnthropicProvider)


def test_ollama_small_model_warning_and_mocked_chat_call(monkeypatch: pytest.MonkeyPatch) -> None:
    small = OllamaProvider(model="qwen2.5:7b")
    assert any("<8B" in w for w in small._warnings)

    large = OllamaProvider(model="qwen2.5:14b")
    assert large._warnings == []

    # Mock httpx.Client.post so zero real network calls occur.
    fake_plan = {
        "calls": [
            {
                "tool": "search_logs",
                "args": {"service": "checkout-api", "start_iso": "-2h", "end_iso": "now"},
            }
        ]
    }

    class _FakeResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "message": {"content": json.dumps(fake_plan)},
                "prompt_eval_count": 200,
                "eval_count": 50,
            }

    monkeypatch.setattr(httpx.Client, "post", lambda self, url, json: _FakeResponse())
    result = small.plan_queries(
        incident={"service": "checkout-api"},
        precheck_facts={},
        runbooks=[],
        collected_evidence={},
        read_round=0,
        missing_data=[],
    )
    assert len(result.calls) == 1
    assert result.calls[0].tool == "search_logs"
    assert result.tokens_used == 250
    assert any("<8B" in w for w in result.warnings)


def test_cost_estimation_and_json_repair_helper() -> None:
    assert _estimate_cost("gemini-2.5-flash", 1_000_000, 1_000_000) == pytest.approx(0.75)
    assert _estimate_cost("gpt-4o-mini", 1_000_000, 0) == pytest.approx(0.15)
    assert _estimate_cost("unknown-model", 1_000_000, 1_000_000) == pytest.approx(1.0)

    repair_calls = 0

    def _repair(_: str) -> str:
        nonlocal repair_calls
        repair_calls += 1
        return '```json\n{"calls": [{"tool": "get_service_status", "args": {"service": "x"}}]}\n```'

    parsed = _parse_with_repair('{"calls": "not-a-list"}', _PlanPayload, _repair)
    assert repair_calls == 1
    assert len(parsed.calls) == 1
    assert parsed.calls[0].tool == "get_service_status"
