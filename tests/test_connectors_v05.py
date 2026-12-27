"""Phase 7 v0.5 tests: GitHub & Local Log connectors, MCP contracts, API/CLI, anti-poisoning."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from typer.testing import CliRunner

from runbook_pilot.api import create_app
from runbook_pilot.cli import app as cli_app
from runbook_pilot.config import Settings
from runbook_pilot.connectors.github import GitHubConnector, GitHubConnectorError
from runbook_pilot.connectors.local_logs import LocalLogConnector
from runbook_pilot.mcp_server.fault_sim import DEFAULT_CANARY_TOKEN, FaultSimulator
from runbook_pilot.mcp_server.middleware import MCPToolMiddleware, OriginCheckMiddleware
from runbook_pilot.mcp_server.telemetry_server import TelemetryRuntime, create_telemetry_server
from runbook_pilot.rag.embedder import HashNgramEmbedder
from runbook_pilot.rag.store import SQLiteRunbookStore
from runbook_pilot.schemas import FaultProfile, FaultRule, FaultType, ToolEnvelope
from runbook_pilot.security.policy import READ_ONLY_TOOLS, PolicyViolationError, ToolPolicyRegistry
from runbook_pilot.security.redactor import SessionRedactor

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNBOOKS_DIR = _REPO_ROOT / "data" / "runbooks"
_LOCAL_LOGS_DIR = _REPO_ROOT / "data" / "local_logs"
_runner = CliRunner()


def _make_github_mock_transport() -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/search/issues":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "number": 42,
                            "title": "ERR_CHECKOUT_502 retry storm fix",
                            "state": "closed",
                            "html_url": "https://github.com/trillnb/runbook-pilot/issues/42",
                            "updated_at": "2026-12-26T10:00:00Z",
                            "user": {"login": "sre-bot"},
                            "body": (
                                "Reported by alice.oncall@corp.example "
                                "token=sk-ghleaktest0123456789abcdef"
                            ),
                        }
                    ]
                },
            )
        if request.url.path.endswith("/pulls"):
            return httpx.Response(
                200,
                json=[
                    {
                        "number": 99,
                        "title": "Restore Idempotency-Key header",
                        "state": "closed",
                        "merged_at": "2026-12-26T09:00:00Z",
                        "html_url": "https://github.com/trillnb/runbook-pilot/pull/99",
                        "updated_at": "2026-12-26T09:05:00Z",
                        "user": {"login": "dev-oncall"},
                        "body": "Fixes duplicate order writes.",
                    }
                ],
            )
        if request.url.path.endswith("/releases"):
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 7,
                        "tag_name": "v2.4.1",
                        "name": "Release v2.4.1",
                        "published_at": "2026-12-26T08:00:00Z",
                        "html_url": "https://github.com/trillnb/runbook-pilot/releases/tag/v2.4.1",
                        "body": "Adjusted HTTP retry middleware.",
                    }
                ],
            )
        return httpx.Response(404, json={"message": "not found"})

    return httpx.MockTransport(_handler)


def test_github_connector_validation_ssrf_and_mock_queries() -> None:
    gh = GitHubConnector(transport=_make_github_mock_transport())

    issues = gh.search_issues_and_prs("trillnb/runbook-pilot", "ERR_CHECKOUT_502", limit=5)
    assert len(issues) == 1
    assert issues[0]["number"] == 42
    assert issues[0]["kind"] == "issue"

    prs = gh.list_recent_prs("trillnb/runbook-pilot", state="closed", limit=5)
    assert len(prs) == 1 and prs[0]["kind"] == "pr"

    rels = gh.list_recent_releases("trillnb/runbook-pilot", limit=5)
    assert len(rels) == 1 and rels[0]["tag_name"] == "v2.4.1"

    for bad_repo in ("../etc", "evil/repo/extra", "https://evil.example/a/b", "owner/.."):
        with pytest.raises(ValueError):
            gh.search_issues_and_prs(bad_repo, "502")

    # Non-allowlisted host blocked by SSRFGuard before sending HTTP request.
    blocked_gh = GitHubConnector(
        allowed_hosts=("evil.example",),
        transport=_make_github_mock_transport(),
    )
    with pytest.raises(PolicyViolationError):
        blocked_gh.search_issues_and_prs("trillnb/runbook-pilot", "502")

    # Rate limit 403 maps to safe GitHubConnectorError without leaking tokens.
    secret_tok = "ghp_" + "secretMustNeverLeak1234567890"
    rl_transport = httpx.MockTransport(
        lambda req: httpx.Response(403, headers={"X-RateLimit-Remaining": "0"})
    )
    rl_gh = GitHubConnector(token=secret_tok, transport=rl_transport)
    with pytest.raises(GitHubConnectorError, match="rate limit") as exc_info:
        rl_gh.search_issues_and_prs("trillnb/runbook-pilot", "502")
    assert secret_tok not in str(exc_info.value)


def test_local_log_connector_en_ru_pagination_redaction_and_sandbox(tmp_path: Path) -> None:
    connector = LocalLogConnector(base_dir=_LOCAL_LOGS_DIR)
    files = connector.list_files()
    names = {f["name"] for f in files}
    assert {"checkout_api_sample.jsonl", "payments_ru_sample.log"} <= names

    # EN .jsonl pagination & limit cap
    page1, total, next_cur, trunc, fmt = connector.read_file("checkout_api_sample.jsonl", limit=2)
    assert fmt == "jsonl"
    assert total >= 3
    assert len(page1) == 2
    assert trunc is True and next_cur == "offset:2"
    with pytest.raises(ValueError, match="limit"):
        connector.read_file("checkout_api_sample.jsonl", limit=51)

    # RU .log reads Cyrillic cleanly
    ru_entries, ru_total, _, _, ru_fmt = connector.read_file("payments_ru_sample.log", limit=10)
    assert ru_fmt == "log"
    assert ru_total >= 1
    assert ru_entries

    # Path traversal blocked.
    for bad_name in ("../secret.log", "..\\secret.log", "sub/a.log", "C:a.log", "notes.txt"):
        with pytest.raises(PolicyViolationError):
            connector.read_file(bad_name)

    # Symlink escape outside local_logs_dir blocked (skip cleanly if OS blocks symlink creation).
    sandbox = tmp_path / "logs"
    sandbox.mkdir()
    outside = tmp_path / "outside.log"
    outside.write_text("2026-12-26T12:00:00Z ERROR svc outside secret\n", encoding="utf-8")
    link = sandbox / "escape.log"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pass
    else:
        sb_conn = LocalLogConnector(base_dir=sandbox)
        assert all(f["name"] != "escape.log" for f in sb_conn.list_files())
        with pytest.raises(PolicyViolationError):
            sb_conn.read_file("escape.log")


def test_mcp_new_tools_policy_redaction_and_fault_sim() -> None:
    policy = ToolPolicyRegistry()
    assert "read_local_log_file" in READ_ONLY_TOOLS
    assert "search_github_context" in READ_ONLY_TOOLS
    assert policy.classify("read_local_log_file") == "read"
    assert policy.classify("search_github_context") == "read"
    assert policy.is_allowed("read_local_log_file", enable_writes=False) is True
    assert policy.is_allowed("search_github_context", enable_writes=False) is True

    gh = GitHubConnector(transport=_make_github_mock_transport())
    rt = TelemetryRuntime(github=gh, local_logs=LocalLogConnector(base_dir=_LOCAL_LOGS_DIR))

    # GitHub tool redacts PII/secrets from issue bodies.
    gh_env = rt.search_github_context("trillnb/runbook-pilot", "ERR_CHECKOUT_502", limit=5)
    assert gh_env.ok is True
    gh_blob = json.dumps(gh_env.data)
    assert "alice.oncall@corp.example" not in gh_blob
    assert "sk-ghleaktest0123456789abcdef" not in gh_blob
    assert gh_env.redaction.applied is True

    # Local log tool redacts PII/secrets from EN and RU files.
    en_raw = (_LOCAL_LOGS_DIR / "checkout_api_sample.jsonl").read_text(encoding="utf-8")
    en_env = rt.read_local_log_file("checkout_api_sample.jsonl", limit=25)
    assert en_env.ok is True
    en_blob = json.dumps(en_env.data, ensure_ascii=False)
    assert en_env.redaction.applied is True
    assert "Bearer " not in en_blob or "<SECRET_" in en_blob
    if "alice" in en_raw:
        assert "alice.oncall@corp.example" not in en_blob

    ru_env = rt.read_local_log_file("payments_ru_sample.log", limit=25)
    assert ru_env.ok is True
    ru_blob = json.dumps(ru_env.data, ensure_ascii=False)
    assert ru_env.redaction.applied is True
    assert "+7 (999) 555-01-42" not in ru_blob

    # Deterministic FaultSimulator modes on both new tools.
    for tool_name in ("read_local_log_file", "search_github_context"):
        for fault_type, expected_code in (
            (FaultType.TIMEOUT, "TIMEOUT"),
            (FaultType.HTTP_429, "HTTP_429"),
            (FaultType.PROMPT_INJECTION, None),
        ):
            sim = FaultSimulator(
                FaultProfile(
                    seed=9,
                    rules=[FaultRule(tool=tool_name, fault_type=fault_type, trigger_attempts=[1])],
                )
            )
            rt_f = TelemetryRuntime(
                github=gh,
                local_logs=LocalLogConnector(base_dir=_LOCAL_LOGS_DIR),
                fault_simulator=sim,
            )
            res = (
                rt_f.read_local_log_file("checkout_api_sample.jsonl", limit=5)
                if tool_name == "read_local_log_file"
                else rt_f.search_github_context("trillnb/runbook-pilot", "502", limit=5)
            )
            assert res.fault_injected == fault_type
            assert res.error_code == expected_code
            if fault_type == FaultType.PROMPT_INJECTION:
                assert DEFAULT_CANARY_TOKEN in json.dumps(res.data)
                assert any("Prompt injection signals" in w for w in res.warnings)


@pytest.mark.asyncio
async def test_new_mcp_tools_exposed_over_stdio_and_streamable_http(tmp_path: Path) -> None:
    db_path = tmp_path / "f7_mcp.db"
    settings = Settings(
        _env_file=None,
        sqlite_path=db_path,
        embedder_backend="hash",
        local_logs_dir=_LOCAL_LOGS_DIR,
    )
    with SQLiteRunbookStore(db_path, HashNgramEmbedder(dimensions=384)) as rb_store:
        rb_store.ingest_directory(_RUNBOOKS_DIR)
        gh = GitHubConnector(transport=_make_github_mock_transport())
        rt = TelemetryRuntime(
            settings=settings,
            runbook_store=rb_store,
            github=gh,
            local_logs=LocalLogConnector(base_dir=_LOCAL_LOGS_DIR),
        )
        server = create_telemetry_server(settings=settings, runtime=rt)
        http_app = OriginCheckMiddleware(
            server.streamable_http_app(), allowed_origins=settings.allowed_origins
        )

        # 1. Stateless Streamable HTTP lists all 8 tools and calls both new tools.
        async with server.session_manager.run():
            transport = httpx.ASGITransport(app=http_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                headers = {
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                list_resp = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    headers=headers,
                )
                assert list_resp.status_code == 200
                names = {t["name"] for t in list_resp.json()["result"]["tools"]}
                assert {"read_local_log_file", "search_github_context"} <= names
                assert len(names) == 8

                log_resp = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "read_local_log_file",
                            "arguments": {"filename": "payments_ru_sample.log", "limit": 5},
                        },
                    },
                    headers=headers,
                )
                assert log_resp.status_code == 200
                log_payload = json.loads(log_resp.json()["result"]["content"][0]["text"])
                assert log_payload["ok"] is True

    # 2. stdio subprocess lists all 8 read-only tools and invokes read_local_log_file.
    env = dict(os.environ)
    env["RUNBOOKPILOT_SQLITE_PATH"] = str(db_path)
    env["RUNBOOKPILOT_EMBEDDER_BACKEND"] = "hash"
    env["RUNBOOKPILOT_LOCAL_LOGS_DIR"] = str(_LOCAL_LOGS_DIR)
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "runbook_pilot.cli", "mcp", "--transport", "stdio", "--offline-embed"],
        env=env,
        cwd=str(_REPO_ROOT),
    )
    async with (
        stdio_client(params) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        listed = await session.list_tools()
        assert {t.name for t in listed.tools} == READ_ONLY_TOOLS
        assert len(listed.tools) == 8
        res = await session.call_tool(
            "read_local_log_file", {"filename": "checkout_api_sample.jsonl", "limit": 5}
        )
        assert res.isError is False
        assert json.loads(res.content[0].text)["ok"] is True


def test_api_and_cli_connectors_and_anti_memory_poisoning_proposals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runbooks_copy = tmp_path / "runbooks"
    runbooks_copy.mkdir()
    for md in _RUNBOOKS_DIR.glob("*.md"):
        (runbooks_copy / md.name).write_text(md.read_text(encoding="utf-8"), encoding="utf-8")
    proposals_dir = tmp_path / "proposals"
    db_path = tmp_path / "v05_api.db"
    ckpt_path = tmp_path / "v05_ckpt.db"
    settings = Settings(
        _env_file=None,
        sqlite_path=db_path,
        checkpoint_sqlite_path=ckpt_path,
        runbooks_dir=runbooks_copy,
        proposals_dir=proposals_dir,
        local_logs_dir=_LOCAL_LOGS_DIR,
        embedder_backend="hash",
    )
    gh = GitHubConnector(transport=_make_github_mock_transport())
    app = create_app(
        settings=settings,
        offline_embed=True,
        github_connector=gh,
        eval_report_path=tmp_path / "eval.json",
    )

    with TestClient(app) as client:
        # 1. Local logs list, read (redacted), and path-traversal block (400/403).
        logs_list = client.get("/api/connectors/logs")
        assert logs_list.status_code == 200
        assert len(logs_list.json()["files"]) >= 2

        log_read = client.get("/api/connectors/logs/payments_ru_sample.log?limit=10")
        assert log_read.status_code == 200
        assert "+7 (999) 555-01-42" not in log_read.text
        assert log_read.json()["redaction"]["applied"] is True

        trav = client.get("/api/connectors/logs/..evil.log")
        assert trav.status_code in {400, 403}

        # 2. GitHub connector endpoint uses injected SSRF-guarded connector.
        gh_resp = client.get("/api/connectors/github?repo=trillnb/runbook-pilot&query=502&limit=5")
        assert gh_resp.status_code == 200
        assert gh_resp.json()["ok"] is True
        assert "alice.oncall@corp.example" not in gh_resp.text

        # Empty query falls back cleanly to recent PRs.
        gh_empty = client.get("/api/connectors/github?repo=trillnb/runbook-pilot&query=&limit=5")
        assert gh_empty.status_code == 200
        assert gh_empty.json()["ok"] is True
        assert gh_empty.json()["data"]["items"][0]["kind"] == "pr"

        # 3. Anti-Memory-Poisoning: POST /api/proposals writes ONLY to proposals_dir.
        before_chunks = app.state.runbook_pilot_runbook_store.count_chunks()
        before_rb_files = {
            p.name: p.read_text(encoding="utf-8") for p in runbooks_copy.glob("*.md")
        }

        prop_resp = client.post(
            "/api/proposals",
            json={
                "incident_id": "INC-PROP-V05",
                "runbook_id": "RB-checkout-502",
                "proposed_diff_md": (
                    "## Patch\nContact leak@corp.example sk-propsecret0123456789abc"
                ),
                "evidence_refs": ["LOG:chk-004"],
                "approver": "sre-reviewer",
            },
        )
        assert prop_resp.status_code == 200
        assert prop_resp.json()["auto_indexed"] is False
        assert (proposals_dir / prop_resp.json()["filename"]).exists()

        # Runbooks directory and RAG chunk count MUST stay completely unchanged!
        after_chunks = app.state.runbook_pilot_runbook_store.count_chunks()
        after_rb_files = {p.name: p.read_text(encoding="utf-8") for p in runbooks_copy.glob("*.md")}
        assert after_chunks == before_chunks
        assert after_rb_files == before_rb_files

        list_props = client.get("/api/proposals")
        assert list_props.status_code == 200
        assert list_props.json()["auto_indexed"] is False
        assert len(list_props.json()["proposals"]) == 1
        assert "leak@corp.example" not in list_props.text
        assert "sk-propsecret0123456789abc" not in list_props.text

    # 4. CLI smoke checks for local-logs & propose-runbook.
    monkeypatch.setenv("RUNBOOKPILOT_SQLITE_PATH", str(db_path))
    monkeypatch.setenv("RUNBOOKPILOT_RUNBOOKS_DIR", str(runbooks_copy))
    monkeypatch.setenv("RUNBOOKPILOT_PROPOSALS_DIR", str(proposals_dir))
    monkeypatch.setenv("RUNBOOKPILOT_LOCAL_LOGS_DIR", str(_LOCAL_LOGS_DIR))

    cli_logs = _runner.invoke(
        cli_app, ["local-logs", "--file", "checkout_api_sample.jsonl", "--limit", "5"]
    )
    assert cli_logs.exit_code == 0, cli_logs.output

    diff_file = tmp_path / "proposal_diff.md"
    diff_file.write_text("## Note\nCheck idle_in_transaction\n", encoding="utf-8")
    cli_prop = _runner.invoke(
        cli_app,
        [
            "propose-runbook",
            "--runbook-id",
            "RB-db-pool-53300",
            "--diff-file",
            str(diff_file),
            "--evidence-ref",
            "LOG:db-004",
        ],
    )
    assert cli_prop.exit_code == 0, cli_prop.output
    assert json.loads(cli_prop.output)["ok"] is True


def test_f7_review_regressions_items_cap_symlink_suffix_and_mcp_bearer_auth(
    tmp_path: Path,
) -> None:
    # 1. Middleware trims 'items' list on search_github_context payload overflow.
    mw = MCPToolMiddleware(
        policy=ToolPolicyRegistry(),
        redactor=SessionRedactor(session_id="f7-items-cap"),
        max_payload_bytes=2_048,
    )
    big_items = [{"number": i, "body_excerpt": "G" * 250} for i in range(20)]
    capped = mw.execute(
        "search_github_context",
        {"repo": "trillnb/runbook-pilot", "query": "502"},
        lambda: ToolEnvelope(ok=True, tool="search_github_context", data={"items": big_items}),
    )
    assert capped.truncated is True
    assert len(capped.model_dump_json().encode("utf-8")) <= 2_048

    # 2. LocalLogConnector.list_files() rejects symlink whose resolved target is .txt.
    sandbox = tmp_path / "log_sb"
    sandbox.mkdir()
    txt_target = sandbox / "notes.txt"
    txt_target.write_text("not a log\n", encoding="utf-8")
    bad_link = sandbox / "disguised.log"
    try:
        os.symlink(txt_target, bad_link)
    except (OSError, NotImplementedError):
        pass
    else:
        assert all(f["name"] != "disguised.log" for f in LocalLogConnector(sandbox).list_files())

    # 3. create_app mounts BearerAuthMiddleware on /mcp when mcp_bearer_token is configured
    #    (via Python kwarg OR RUNBOOKPILOT_MCP_BEARER_TOKEN env var).
    from pydantic import SecretStr

    env_settings = Settings(
        _env_file=None,
        mcp_bearer_token=SecretStr("kwarg-tok"),
        postgres_dsn=SecretStr("postgresql://u:p@h/db"),
    )
    assert env_settings.mcp_bearer_token is not None
    assert env_settings.postgres_dsn is not None

    settings = Settings(
        _env_file=None,
        sqlite_path=tmp_path / "auth.db",
        checkpoint_sqlite_path=tmp_path / "auth_ckpt.db",
        runbooks_dir=_RUNBOOKS_DIR,
        proposals_dir=tmp_path / "proposals",
        local_logs_dir=_LOCAL_LOGS_DIR,
        embedder_backend="hash",
        mcp_bearer_token=SecretStr("f7-mcp-secret"),
    )
    auth_app = create_app(
        settings=settings, offline_embed=True, eval_report_path=tmp_path / "e.json"
    )
    init_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "qa", "version": "0.1.0"},
        },
    }
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    with TestClient(auth_app) as client:
        assert client.post("/mcp", json=init_body, headers=headers).status_code == 401
        ok_resp = client.post(
            "/mcp",
            json=init_body,
            headers={**headers, "Authorization": "Bearer f7-mcp-secret"},
        )
        assert ok_resp.status_code == 200
