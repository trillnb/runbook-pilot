"""v1.0 production observability adapters: read-only Loki & Prometheus connectors."""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlencode

import httpx

from runbook_pilot.security.policy import SSRFGuard

_MAX_QUERY_LEN = 1024


class ObservabilityConnectorError(RuntimeError):
    """Safe error raised by Loki / Prometheus connectors."""


def _validate_query_expr(expr: str) -> str:
    cleaned = expr.strip()
    if not cleaned:
        raise ValueError("Query expression must not be empty")
    if len(cleaned) > _MAX_QUERY_LEN:
        raise ValueError(f"Query expression exceeds {_MAX_QUERY_LEN} chars")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError("Query expression must not contain control characters")
    return cleaned


class LokiConnector:
    """Read-only Grafana Loki HTTP API adapter (v1.0 prod profile, SSRF-guarded)."""

    def __init__(
        self,
        base_url: str,
        *,
        allowed_hosts: Sequence[str] = (),
        bearer_token: str | None = None,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.ssrf_guard = SSRFGuard(allowed_hosts=allowed_hosts)
        self.ssrf_guard.validate_url(self.base_url)
        self._bearer_token = bearer_token.strip() if bearer_token and bearer_token.strip() else None
        self.timeout_seconds = min(max(timeout_seconds, 0.5), 30.0)
        self._transport = transport

    def query_range(
        self,
        query: str,
        *,
        start_ns: int | None = None,
        end_ns: int | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Execute a bounded read-only Loki ``query_range`` request."""
        expr = _validate_query_expr(query)
        if not (1 <= limit <= 200):
            raise ValueError("limit must be between 1 and 200")
        params: dict[str, str] = {"query": expr, "limit": str(limit)}
        if start_ns is not None:
            params["start"] = str(start_ns)
        if end_ns is not None:
            params["end"] = str(end_ns)
        url = self.ssrf_guard.validate_url(
            f"{self.base_url}/loki/api/v1/query_range?{urlencode(params)}"
        )
        headers: dict[str, str] = {"Accept": "application/json"}
        if self._bearer_token is not None:
            headers["Authorization"] = f"Bearer {self._bearer_token}"

        try:
            with httpx.Client(
                timeout=self.timeout_seconds,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            raise ObservabilityConnectorError(
                f"Loki request failed ({type(exc).__name__})"
            ) from exc

        if response.status_code >= 400:
            raise ObservabilityConnectorError(f"Loki returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ObservabilityConnectorError("Loki returned invalid JSON") from exc
        streams = (
            payload.get("data", {}).get("result", [])
            if isinstance(payload, dict)
            else []
        )
        entries: list[dict[str, Any]] = []
        for stream in streams:
            if not isinstance(stream, dict):
                continue
            labels = stream.get("stream", {})
            for pair in stream.get("values", []):
                if isinstance(pair, list) and len(pair) == 2:
                    entries.append(
                        {
                            "ts_ns": str(pair[0]),
                            "labels": dict(labels) if isinstance(labels, dict) else {},
                            "message": str(pair[1])[:1024],
                        }
                    )
                    if len(entries) >= limit:
                        return entries
        return entries


class PrometheusConnector:
    """Read-only Prometheus HTTP API adapter (v1.0 prod profile, SSRF-guarded)."""

    def __init__(
        self,
        base_url: str,
        *,
        allowed_hosts: Sequence[str] = (),
        bearer_token: str | None = None,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.ssrf_guard = SSRFGuard(allowed_hosts=allowed_hosts)
        self.ssrf_guard.validate_url(self.base_url)
        self._bearer_token = bearer_token.strip() if bearer_token and bearer_token.strip() else None
        self.timeout_seconds = min(max(timeout_seconds, 0.5), 30.0)
        self._transport = transport

    def query_range(
        self,
        query: str,
        *,
        start_iso: str,
        end_iso: str,
        step_sec: int = 60,
    ) -> list[dict[str, Any]]:
        """Execute a bounded read-only Prometheus ``query_range`` request."""
        expr = _validate_query_expr(query)
        if not (15 <= step_sec <= 3600):
            raise ValueError("step_sec must be between 15 and 3600")
        params = urlencode(
            {
                "query": expr,
                "start": start_iso.strip(),
                "end": end_iso.strip(),
                "step": str(step_sec),
            }
        )
        url = self.ssrf_guard.validate_url(f"{self.base_url}/api/v1/query_range?{params}")
        headers: dict[str, str] = {"Accept": "application/json"}
        if self._bearer_token is not None:
            headers["Authorization"] = f"Bearer {self._bearer_token}"

        try:
            with httpx.Client(
                timeout=self.timeout_seconds,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            raise ObservabilityConnectorError(
                f"Prometheus request failed ({type(exc).__name__})"
            ) from exc

        if response.status_code >= 400:
            raise ObservabilityConnectorError(f"Prometheus returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ObservabilityConnectorError("Prometheus returned invalid JSON") from exc
        series = (
            payload.get("data", {}).get("result", [])
            if isinstance(payload, dict)
            else []
        )
        results: list[dict[str, Any]] = []
        for item in series:
            if not isinstance(item, dict):
                continue
            metric = item.get("metric", {})
            points: list[dict[str, Any]] = []
            for pair in item.get("values", []):
                if not isinstance(pair, list) or len(pair) != 2:
                    continue
                try:
                    val = float(pair[1])
                except (TypeError, ValueError):
                    continue
                if not math.isfinite(val):
                    continue
                points.append({"ts": pair[0], "value": val})
            results.append(
                {
                    "metric": dict(metric) if isinstance(metric, dict) else {},
                    "points": points,
                }
            )
        return results
