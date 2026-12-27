"""FastAPI REST/SSE API server mounting the stateless Streamable HTTP telemetry MCP server."""

from runbook_pilot.api.app import create_app

__all__ = ["create_app"]
