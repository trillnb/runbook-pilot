"""Phase 3 contract tests for telemetry FastMCP server (stdio + stateless Streamable HTTP)."""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from runbook_pilot.config import Settings
from runbook_pilot.mcp_server.fixtures import (
    METRIC_WHITELIST,
    REFERENCE_UTC,
    TelemetryFixtures,
    normalize_iso_timestamp,
)
from runbook_pilot.mcp_server.middleware import MCPToolMiddleware, OriginCheckMiddleware
from runbook_pilot.mcp_server.telemetry_server import TelemetryRuntime, create_telemetry_server
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.store import SQLiteRunbookStore
from runbook_pilot.schemas import ToolEnvelope
from runbook_pilot.security.policy import READ_ONLY_TOOLS, ToolPolicyRegistry
from runbook_pilot.security.redactor import SessionRedactor

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"


def _parse_mcp_tool_json(call_result: Any) -> dict[str, Any]:
    assert call_result.isError is False, f"MCP tool call returned error: {call_result}"
    assert call_result.content
    text = call_result.content[0].text
    parsed: dict[str, Any] = json.loads(text)
    return parsed


def test_normalize_iso_timestamp_handles_iso_and_relative_offsets() -> None:
    assert normalize_iso_timestamp("now", REFERENCE_UTC) == REFERENCE_UTC
    assert normalize_iso_timestamp("-30m", REFERENCE_UTC) == REFERENCE_UTC - timedelta(minutes=30)
    assert normalize_iso_timestamp("-2h", REFERENCE_UTC) == REFERENCE_UTC - timedelta(hours=2)
    assert normalize_iso_timestamp("-1d", REFERENCE_UTC) == REFERENCE_UTC - timedelta(days=1)
    assert normalize_iso_timestamp("2026-12-26T10:00:00Z", REFERENCE_UTC) == datetime(
        2026, 12, 26, 10, 0, tzinfo=UTC
    )
    with pytest.raises(ValueError, match="empty"):
        normalize_iso_timestamp("   ", REFERENCE_UTC)
    with pytest.raises(ValueError, match="365 days"):
        normalize_iso_timestamp("-400d", REFERENCE_UTC)
    with pytest.raises(ValueError, match="Invalid timestamp"):
        normalize_iso_timestamp("last tuesday", REFERENCE_UTC)


def test_telemetry_pagination_caps_whitelist_redaction_and_runbooks() -> None:
    with SQLiteRunbookStore(":memory:", HashNgramEmbedder(dimensions=384)) as rb_store:
        rb_store.ingest_directory(_RUNBOOKS_DIR, as_of=datetime(2026, 12, 26, tzinfo=UTC).date())
        rt = TelemetryRuntime(runbook_store=rb_store)

        # 1. Pagination across checkout-api logs (44 total).
        page1 = rt.search_logs("checkout-api", "-4h", "now", limit=10)
        assert page1.ok is True
        assert page1.truncated is True
        assert page1.next_cursor == "offset:10"
        assert page1.data is not None
        assert page1.data["total_matched"] == 44
        assert len(page1.data["entries"]) == 10

        page2 = rt.search_logs("checkout-api", "-4h", "now", limit=10, cursor=page1.next_cursor)
        assert page2.ok is True
        assert page2.data is not None
        ids1 = {e["log_id"] for e in page1.data["entries"]}
        ids2 = {e["log_id"] for e in page2.data["entries"]}
        assert ids1.isdisjoint(ids2)

        # 2. Hard limits enforced.
        over_limit = rt.search_logs("checkout-api", "-4h", "now", limit=51)
        assert over_limit.ok is False
        assert over_limit.error_code == "INVALID_LIMIT"

        bad_window = rt.search_logs("checkout-api", "now", "-2h")
        assert bad_window.ok is False
        assert bad_window.error_code == "INVALID_WINDOW"

        # 3. PII & secret redaction applied on logs and deployments.
        raw_page1 = json.dumps(page1.data, ensure_ascii=False)
        for leak in (
            "alice.oncall@corp.example",
            "sk-mock00001111222233334444",
            "4111-1111-1111-1111",
            "192.168.42.17",
        ):
            assert leak not in raw_page1
        assert page1.redaction.applied is True

        db_logs = rt.search_logs("orders-db", "-4h", "now", limit=10)
        assert db_logs.ok is True
        assert "postgres://" not in json.dumps(db_logs.data)
        assert "dbpass1234" not in json.dumps(db_logs.data)

        deploys = rt.get_recent_deployments("checkout-api", window_minutes=180)
        assert deploys.ok is True
        assert deploys.data is not None
        assert len(deploys.data["deployments"]) >= 1
        assert "release.bot@corp.example" not in json.dumps(deploys.data)
        assert "<EMAIL_" in json.dumps(deploys.data)

        # 4. Metric whitelist rejects arbitrary PromQL injection.
        assert len(METRIC_WHITELIST) == 7
        bad_metric = rt.query_metrics(
            "checkout-api",
            "sum(rate(http_requests_total[5m]))",
            "-2h",
            "now",
        )
        assert bad_metric.ok is False
        assert bad_metric.error_code == "INVALID_METRIC"

        good_metric = rt.query_metrics("checkout-api", "error_rate_5xx", "-2h", "now", step_sec=120)
        assert good_metric.ok is True
        assert good_metric.data is not None
        assert good_metric.data["anomaly_detected"] is True
        assert len(good_metric.data["points"]) > 1

        # 5. search_runbooks_mcp returns real chunks including stale metadata warning.
        rb_res = rt.search_runbooks_mcp(
            "FLUSHALL deprecated systemd", service="checkout-api", top_k=5
        )
        assert rb_res.ok is True
        assert rb_res.data is not None
        chunks = rb_res.data["chunks"]
        assert len(chunks) >= 1
        assert any(c["is_stale"] is True for c in chunks)
        assert any("STALE RUNBOOK WARNING" in w for w in rb_res.warnings)

        # 6. Fencing wraps telemetry payload safely.
        fenced = MCPToolMiddleware.fence_envelope_text(page1)
        assert fenced.startswith('<untrusted_telemetry source="search_logs">')
        assert fenced.endswith("</untrusted_telemetry>")


def test_middleware_payload_byte_cap_timeout_and_rate_limit() -> None:
    mw = MCPToolMiddleware(
        policy=ToolPolicyRegistry(),
        redactor=SessionRedactor(session_id="mw-cap-test"),
        max_payload_bytes=16_384,
        max_log_lines=200,
        tool_timeout_seconds=0.15,
        rate_limit_per_minute=2,
    )

    huge_entries = [
        {"log_id": f"big-{i}", "message": "X" * 1024} for i in range(40)
    ]
    capped = mw.execute(
        "search_logs",
        {"service": "checkout-api"},
        lambda: ToolEnvelope(
            ok=True,
            tool="search_logs",
            data={"entries": huge_entries, "total_matched": 40},
        ),
    )
    assert capped.ok is True
    assert capped.truncated is True
    assert capped.next_cursor is not None
    assert len(capped.model_dump_json().encode("utf-8")) <= 16_384

    def _slow() -> ToolEnvelope[dict[str, Any]]:
        time.sleep(0.5)
        return ToolEnvelope(ok=True, tool="get_service_status", data={})

    timed_out = mw.execute("get_service_status", {"service": "checkout-api"}, _slow)
    assert timed_out.ok is False
    assert timed_out.error_code == "TIMEOUT"

    # Third call within a minute triggers rate limit.
    rate_limited = mw.execute(
        "get_service_status",
        {"service": "checkout-api"},
        lambda: ToolEnvelope(ok=True, tool="get_service_status", data={}),
    )
    assert rate_limited.ok is False
    assert rate_limited.error_code == "RATE_LIMITED"


def test_middleware_page2_cursor_offset_and_strict_byte_cap() -> None:
    mw = MCPToolMiddleware(
        policy=ToolPolicyRegistry(),
        redactor=SessionRedactor(session_id="mw-offset-test"),
        max_payload_bytes=2_048,
        max_log_lines=200,
    )
    entries = [{"log_id": f"p2-{i}", "message": "Y" * 200} for i in range(15)]
    capped = mw.execute(
        "search_logs",
        {"service": "checkout-api", "cursor": "offset:10"},
        lambda: ToolEnvelope(
            ok=True,
            tool="search_logs",
            data={"entries": entries, "total_matched": 44},
        ),
    )
    assert capped.ok is True
    assert capped.truncated is True
    assert capped.data is not None
    kept = len(capped.data["entries"])
    assert 0 < kept < 15
    assert capped.next_cursor == f"offset:{10 + kept}"
    assert len(capped.model_dump_json().encode("utf-8")) <= 2_048

    # Ultra-tight cap drops data cleanly while preserving strict byte cap.
    tiny_mw = MCPToolMiddleware(
        policy=ToolPolicyRegistry(),
        redactor=SessionRedactor(session_id="mw-tiny-test"),
        max_payload_bytes=512,
    )
    dropped = tiny_mw.execute(
        "search_logs",
        {"service": "checkout-api"},
        lambda: ToolEnvelope(
            ok=True,
            tool="search_logs",
            data={"entries": [{"log_id": "x", "message": "Z" * 1024}], "total_matched": 1},
        ),
    )
    assert dropped.truncated is True
    assert len(dropped.model_dump_json().encode("utf-8")) <= 512


@pytest.mark.asyncio
async def test_stateless_streamable_http_contract_and_origin_check(tmp_path: Path) -> None:
    db_path = tmp_path / "http_rag.db"
    settings = Settings(
        _env_file=None,
        sqlite_path=db_path,
        embedder_backend="hash",
        allowed_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    )
    with SQLiteRunbookStore(db_path, HashNgramEmbedder(dimensions=384)) as rb_store:
        rb_store.ingest_directory(_RUNBOOKS_DIR, as_of=datetime(2026, 12, 26, tzinfo=UTC).date())
        server = create_telemetry_server(settings=settings, runbook_store=rb_store)
        raw_app = server.streamable_http_app()
        http_app = OriginCheckMiddleware(raw_app, allowed_origins=settings.allowed_origins)

        async with server.session_manager.run():
            transport = httpx.ASGITransport(app=http_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                base_headers = {
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                init_body = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "qa-test", "version": "0.1.0"},
                    },
                }

                # 1. Evil Origin rejected with HTTP 403.
                evil_resp = await client.post(
                    "/mcp",
                    json=init_body,
                    headers={**base_headers, "Origin": "https://evil.example"},
                )
                assert evil_resp.status_code == 403
                assert evil_resp.json()["error"] == "forbidden_origin"

                # 1b. Duplicate/multiple Origin headers rejected with HTTP 403.
                dup_headers = [
                    ("Accept", "application/json, text/event-stream"),
                    ("Content-Type", "application/json"),
                    ("Origin", "http://127.0.0.1:5173"),
                    ("Origin", "https://evil.example"),
                ]
                dup_resp = await client.post("/mcp", json=init_body, headers=dup_headers)
                assert dup_resp.status_code == 403
                assert dup_resp.json()["error"] == "forbidden_origin"

                # 2. Missing Origin allowed (stateless POST without session ID).
                init_resp = await client.post("/mcp", json=init_body, headers=base_headers)
                assert init_resp.status_code == 200
                assert init_resp.json()["result"]["serverInfo"]["name"] == (
                    "runbookpilot-telemetry-mcp"
                )

                # 3. Valid allowed Origin succeeds independently (no sticky session header).
                list_resp = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    headers={**base_headers, "Origin": "http://127.0.0.1:5173"},
                )
                assert list_resp.status_code == 200
                tools = list_resp.json()["result"]["tools"]
                assert {t["name"] for t in tools} == READ_ONLY_TOOLS

                # 4. Independent stateless tools/call succeeds.
                call_resp = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "get_service_status",
                            "arguments": {"service": "checkout-api"},
                        },
                    },
                    headers={**base_headers, "Origin": "http://localhost:5173"},
                )
                assert call_resp.status_code == 200
                tool_text = call_resp.json()["result"]["content"][0]["text"]
                payload = json.loads(tool_text)
                assert payload["ok"] is True
                assert payload["data"]["health"] == "degraded"


@pytest.mark.asyncio
async def test_stdio_transport_contract_all_six_read_only_tools(tmp_path: Path) -> None:
    db_path = tmp_path / "stdio_rag.db"
    with SQLiteRunbookStore(db_path, HashNgramEmbedder(dimensions=384)) as rb_store:
        rb_store.ingest_directory(_RUNBOOKS_DIR, as_of=datetime(2026, 12, 26, tzinfo=UTC).date())

    env = dict(os.environ)
    env["RUNBOOKPILOT_SQLITE_PATH"] = str(db_path)
    env["RUNBOOKPILOT_EMBEDDER_BACKEND"] = "hash"
    env["RUNBOOKPILOT_ENABLE_WRITES"] = "false"

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "runbook_pilot.cli", "mcp", "--transport", "stdio", "--offline-embed"],
        env=env,
        cwd=str(_REPO_ROOT),
    )

    async with (
        stdio_client(server_params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        listed = await session.list_tools()
        assert {tool.name for tool in listed.tools} == READ_ONLY_TOOLS

        # Call all 6 read-only tools end-to-end over stdio.
        logs = _parse_mcp_tool_json(
            await session.call_tool(
                "search_logs",
                {"service": "checkout-api", "start_iso": "-4h", "end_iso": "now", "limit": 5},
            )
        )
        assert logs["ok"] is True
        assert logs["data"]["entries"]
        assert "alice.oncall@corp.example" not in json.dumps(logs["data"])

        ctx = _parse_mcp_tool_json(
            await session.call_tool(
                "get_log_context", {"log_id": "chk-004", "before": 1, "after": 1}
            )
        )
        assert ctx["ok"] is True
        assert ctx["data"]["anchor_log_id"] == "chk-004"

        metrics = _parse_mcp_tool_json(
            await session.call_tool(
                "query_metrics",
                {
                    "service": "checkout-api",
                    "metric": "error_rate_5xx",
                    "start_iso": "-2h",
                    "end_iso": "now",
                },
            )
        )
        assert metrics["ok"] is True
        assert metrics["data"]["anomaly_detected"] is True

        status = _parse_mcp_tool_json(
            await session.call_tool("get_service_status", {"service": "orders-db"})
        )
        assert status["ok"] is True
        assert status["data"]["service"] == "orders-db"

        deploys = _parse_mcp_tool_json(
            await session.call_tool("get_recent_deployments", {"service": "checkout-api"})
        )
        assert deploys["ok"] is True
        assert "release.bot@corp.example" not in json.dumps(deploys["data"])

        rbs = _parse_mcp_tool_json(
            await session.call_tool(
                "search_runbooks_mcp",
                {"query": "ERR_CHECKOUT_502", "service": "checkout-api", "top_k": 3},
            )
        )
        assert rbs["ok"] is True
        assert rbs["data"]["chunks"]

    # Ensure TelemetryFixtures default reference matches REFERENCE_UTC.
    assert TelemetryFixtures().reference_utc == REFERENCE_UTC
