---
name: add-mcp-tool
description: Checklist and contract rules for adding a new read-only or gated mutating MCP tool to RunbookPilot.
---

# Adding a New MCP Tool to RunbookPilot

Follow these steps strictly before merging any new MCP tool:

1. **Classify Trust Level:** Register the tool explicitly in `ToolPolicyRegistry` (`src/runbook_pilot/security/policy.py`) as either `read_only` or `mutating`. Do NOT rely solely on FastMCP tool annotations.
2. **Choose the Right Server:**
   - Read-only telemetry tools go into `src/runbook_pilot/mcp_server/telemetry_server.py`.
   - Mutating tools go into `src/runbook_pilot/mcp_server/actions_server.py` and MUST require `idempotency_key` and `dry_run: bool = True`.
3. **Wrap in `ToolEnvelope[T]`:** Return the standard `ToolEnvelope` contract with `partial`, `truncated`, `next_cursor`, `warnings`, `redaction`, and `fault_injected`.
4. **Enforce Hard Caps & Validation:**
   - Validate identifiers (`service`, ISO-8601 timestamps, strict numeric bounds) with Pydantic v2.
   - Enforce `max_tool_payload_bytes` (≤32 KB) and pagination cursors.
5. **Pass Through Middleware:** Ensure redaction (`redactor.py`), untrusted-data delimiter fencing, and audit span emission run automatically.
6. **Add Fault Simulator Hooks:** Wire the new tool into `fault_sim.py` so `timeout`, `http_429`, `malformed_json`, and `prompt_injection_in_log` can be tested deterministically.
7. **Add Contract Tests:** Test both `stdio` and stateless `Streamable HTTP` schemas, payload caps, and write-disable enforcement.
