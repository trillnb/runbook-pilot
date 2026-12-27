"""Phase 7 v1.0 production profile tests: Loki/Prom, Slack/Telegram, pg_store, BearerAuth."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from typing import Any

import httpx
import pytest

from runbook_pilot.connectors.notifications import (
    SlackApprovalAdapter,
    TelegramApprovalAdapter,
    format_approval_payload,
)
from runbook_pilot.connectors.observability import (
    LokiConnector,
    ObservabilityConnectorError,
    PrometheusConnector,
)
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.pg_store import RRF_SEARCH_SQL, PostgresRunbookStore
from runbook_pilot.rag.store import RunbookStore
from runbook_pilot.schemas import BlastRadius, ProposedAction
from runbook_pilot.security.auth import BearerAuthMiddleware, TokenClaims
from runbook_pilot.security.policy import PolicyViolationError
from runbook_pilot.security.redactor import SessionRedactor


def test_loki_and_prometheus_ssrf_guard_and_parsing() -> None:
    # Default-deny empty allowlist and private/loopback/metadata URLs MUST be blocked.
    for bad_url in (
        "http://127.0.0.1:3100",
        "http://169.254.169.254",
        "https://unlisted.example.com",
    ):
        with pytest.raises(PolicyViolationError):
            LokiConnector(bad_url, allowed_hosts=("loki.corp.example",))
        with pytest.raises(PolicyViolationError):
            PrometheusConnector(bad_url, allowed_hosts=("prom.corp.example",))

    # Empty allowlist rejects even public hosts.
    with pytest.raises(PolicyViolationError):
        LokiConnector("https://loki.corp.example", allowed_hosts=())

    loki_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "data": {
                    "result": [
                        {
                            "stream": {"service": "checkout-api"},
                            "values": [["1700000000000000000", "ERR_CHECKOUT_502 timeout"]],
                        }
                    ]
                }
            },
        )
    )
    loki = LokiConnector(
        "https://loki.corp.example",
        allowed_hosts=("loki.corp.example",),
        bearer_token="tok-secret",
        transport=loki_transport,
    )
    logs = loki.query_range('{service="checkout-api"}', limit=10)
    assert len(logs) == 1
    assert logs[0]["message"] == "ERR_CHECKOUT_502 timeout"

    with pytest.raises(ValueError, match="empty"):
        loki.query_range("   ")
    with pytest.raises(ValueError, match="control"):
        loki.query_range("bad\nexpr")

    prom_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "data": {
                    "result": [
                        {
                            "metric": {"service": "checkout-api"},
                            "values": [[1700000000, "12.5"], [1700000060, "14.8"]],
                        }
                    ]
                }
            },
        )
    )
    prom = PrometheusConnector(
        "https://prom.corp.example",
        allowed_hosts=("prom.corp.example",),
        transport=prom_transport,
    )
    series = prom.query_range(
        'rate(http_requests_total{status="502"}[5m])',
        start_iso="2026-12-26T10:00:00Z",
        end_iso="2026-12-26T11:00:00Z",
        step_sec=60,
    )
    assert len(series) == 1
    assert series[0]["points"][-1]["value"] == pytest.approx(14.8)

    with pytest.raises(ValueError, match="step_sec"):
        prom.query_range("up", start_iso="a", end_iso="b", step_sec=5)

    # HTTP 500 maps to ObservabilityConnectorError.
    err_prom = PrometheusConnector(
        "https://prom.corp.example",
        allowed_hosts=("prom.corp.example",),
        transport=httpx.MockTransport(lambda req: httpx.Response(500)),
    )
    with pytest.raises(ObservabilityConnectorError, match="HTTP 500"):
        err_prom.query_range("up", start_iso="a", end_iso="b")

    # Malformed JSON and non-numeric/NaN/inf Prometheus samples handled safely.
    bad_json_loki = LokiConnector(
        "https://loki.corp.example",
        allowed_hosts=("loki.corp.example",),
        transport=httpx.MockTransport(lambda req: httpx.Response(200, text="{not-json")),
    )
    with pytest.raises(ObservabilityConnectorError, match="invalid JSON"):
        bad_json_loki.query_range('{service="api"}')

    nan_prom = PrometheusConnector(
        "https://prom.corp.example",
        allowed_hosts=("prom.corp.example",),
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "data": {
                        "result": [
                            {
                                "metric": {"service": "api"},
                                "values": [
                                    [1, "NaN"],
                                    [2, "inf"],
                                    [3, "oops"],
                                    [4, "3.5"],
                                ],
                            }
                        ]
                    }
                },
            )
        ),
    )
    parsed_nan = nan_prom.query_range("up", start_iso="a", end_iso="b")
    assert parsed_nan[0]["points"] == [{"ts": 4, "value": 3.5}]


def test_slack_and_telegram_hitl_adapters_redaction_and_signatures() -> None:
    raw_email = "oncall.alice@corp.example"
    raw_secret = "sk-hitlcardsecret0123456789abc"
    pending = ProposedAction(
        tool_name="rollback_deployment",
        service="checkout-api",
        args={"service": "checkout-api", "target_version": "v2.4.0"},
        reason=f"Triggered by {raw_email} with token={raw_secret}",
        blast_radius=BlastRadius.HIGH,
        dry_run_preview=f"Rollback notice for {raw_email}",
        evidence_refs=["LOG:chk-004"],
        idempotency_key="a" * 64,
    )
    redactor = SessionRedactor(session_id="INC-NOTIFY")
    card = format_approval_payload(
        pending, incident_id="INC-NOTIFY", thread_id="thr-n1", redactor=redactor
    )
    assert raw_email not in json.dumps(card)
    assert raw_secret not in json.dumps(card)

    # Slack v0=HMAC-SHA256 verification + replay window (>300s rejected)
    slack_secret = "slack-signing-secret-xyz"
    slack = SlackApprovalAdapter(slack_secret, replay_window_sec=300)
    slack_msg = slack.build_message(
        pending, incident_id="INC-NOTIFY", thread_id="thr-n1", redactor=redactor
    )
    assert raw_email not in json.dumps(slack_msg)
    assert raw_secret not in json.dumps(slack_msg)

    body = b'{"actions":[{"action_id":"runbookpilot_approve"}]}'
    now_ts = int(time.time())
    ts_str = str(now_ts)
    sig = "v0=" + hmac.new(
        slack_secret.encode("utf-8"),
        f"v0:{ts_str}:".encode() + body,
        hashlib.sha256,
    ).hexdigest()
    assert slack.verify_signature(body, ts_str, sig, now_epoch=now_ts) is True
    assert slack.verify_signature(body + b" ", ts_str, sig, now_epoch=now_ts) is False
    assert slack.verify_signature(body, str(now_ts - 301), sig, now_epoch=now_ts) is False
    assert slack.verify_signature(body, ts_str, "v0=deadbeef", now_epoch=now_ts) is False

    dec = slack.parse_decision(
        {
            "actions": [{"action_id": "runbookpilot_approve"}],
            "user": {"username": raw_email},
            "reason": f"Approved {raw_secret}",
            "override_blueprint": "false",
        },
        redactor=redactor,
    )
    assert dec.approved is True
    assert dec.override_blueprint is False
    assert raw_email not in dec.approver
    assert raw_secret not in dec.reason

    # Telegram secret header constant-time check + parse
    tg = TelegramApprovalAdapter("tg-secret-token-123")
    tg_msg = tg.build_message(
        pending, incident_id="INC-NOTIFY", thread_id="thr-n1", redactor=redactor
    )
    assert raw_email not in json.dumps(tg_msg)
    assert tg.verify_secret_token("tg-secret-token-123") is True
    assert tg.verify_secret_token("wrong-secret") is False
    assert tg.verify_secret_token(None) is False

    tg_dec = tg.parse_decision(
        {
            "callback_query": {"data": "reject:thr-n1", "from": {"username": "sre_lead"}},
            "reason": "Hold off",
            "override_blueprint": "true",
        }
    )
    assert tg_dec.approved is False
    assert tg_dec.override_blueprint is False
    assert tg_dec.approver == "sre_lead"


def test_postgres_runbook_store_imports_cleanly_and_validates_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = PostgresRunbookStore("postgresql://user:pass@db.internal:5432/rp", HashNgramEmbedder())
    assert isinstance(store, RunbookStore)

    ddl = store.schema_sql()
    assert "CREATE EXTENSION IF NOT EXISTS vector" in ddl
    assert "vector(384)" in ddl
    assert "tsvector" in ddl
    assert "USING GIN (tsv)" in ddl
    assert "hnsw" in ddl

    assert "FULL OUTER JOIN" in RRF_SEARCH_SQL
    assert "rrf_score" in RRF_SEARCH_SQL

    # Simulate psycopg missing -> clear RuntimeError instead of crash at import time.
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(RuntimeError, match="psycopg is not installed"):
        store.count_chunks()


@pytest.mark.asyncio
async def test_bearer_auth_middleware_disabled_401_403_and_valid_token() -> None:
    async def _echo_app(scope: Any, receive: Any, send: Any) -> None:
        body = b'{"ok":true}'
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": body})

    # 1. Disabled by default passes straight through.
    disabled = BearerAuthMiddleware(_echo_app)
    assert disabled.enabled is False
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=disabled), base_url="http://testserver"
    ) as client:
        assert (await client.get("/mcp")).status_code == 200

    # 2. Static bearer token rejects missing/wrong with 401 + WWW-Authenticate.
    guarded = BearerAuthMiddleware(_echo_app, static_token="super-mcp-token-xyz")
    assert guarded.enabled is True
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=guarded), base_url="http://testserver"
    ) as client:
        assert (await client.get("/health")).status_code == 200  # unprotected path

        missing = await client.post("/mcp")
        assert missing.status_code == 401
        assert "Bearer" in missing.headers["www-authenticate"]

        wrong = await client.post("/mcp", headers={"Authorization": "Bearer wrong-token"})
        assert wrong.status_code == 401
        assert "Bearer" in wrong.headers["www-authenticate"]

        ok = await client.post("/mcp", headers={"Authorization": "Bearer super-mcp-token-xyz"})
        assert ok.status_code == 200

    # 3. Missing required scope returns 403 + insufficient_scope.
    scoped = BearerAuthMiddleware(
        _echo_app,
        verifier=lambda tok: (
            TokenClaims(subject="u1", scopes=frozenset({"other:scope"}))
            if tok == "limited"
            else TokenClaims(subject="u2", scopes=frozenset({"mcp:read"}))
        ),
        required_scopes=("mcp:read",),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=scoped), base_url="http://testserver"
    ) as client:
        forb = await client.post("/mcp", headers={"Authorization": "Bearer limited"})
        assert forb.status_code == 403
        assert "insufficient_scope" in forb.headers["www-authenticate"]
        ok_scoped = await client.post("/mcp", headers={"Authorization": "Bearer full"})
        assert ok_scoped.status_code == 200
