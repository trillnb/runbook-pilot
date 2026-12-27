"""Read-only GitHub Issues / PRs / Releases connector guarded by SSRFGuard."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import urlencode

import httpx

from runbook_pilot.security.policy import SSRFGuard

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_API_BASE = "https://api.github.com"


class GitHubConnectorError(RuntimeError):
    """Safe error raised by ``GitHubConnector`` (never embeds raw auth tokens)."""


def validate_repo_slug(repo: str) -> str:
    """Validate an ``owner/repo`` slug strictly."""
    cleaned = repo.strip()
    if not _REPO_RE.match(cleaned):
        raise ValueError(f"Invalid GitHub repository slug: {repo!r}")
    owner, name = cleaned.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."} or ".." in owner or ".." in name:
        raise ValueError(f"Unsafe GitHub repository slug: {repo!r}")
    return f"{owner}/{name}"


class GitHubConnector:
    """Read-only GitHub REST v3 connector supporting zero-key public repos or optional PAT."""

    def __init__(
        self,
        *,
        token: str | None = None,
        timeout_seconds: float = 5.0,
        allowed_hosts: Sequence[str] = ("api.github.com",),
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._token = token.strip() if token and token.strip() else None
        self.timeout_seconds = min(max(timeout_seconds, 0.5), 30.0)
        self.ssrf_guard = SSRFGuard(allowed_hosts=allowed_hosts)
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "runbook-pilot/0.1",
        }
        if self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _get_json(self, url: str) -> Any:
        safe_url = self.ssrf_guard.validate_url(url)
        try:
            with httpx.Client(
                timeout=self.timeout_seconds,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = client.get(safe_url, headers=self._headers())
        except httpx.HTTPError as exc:
            raise GitHubConnectorError(
                f"GitHub request failed ({type(exc).__name__})"
            ) from exc

        if response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
            raise GitHubConnectorError("GitHub API rate limit exceeded (403)")
        if response.status_code >= 400:
            raise GitHubConnectorError(f"GitHub API returned HTTP {response.status_code}")

        try:
            return response.json()
        except ValueError as exc:
            raise GitHubConnectorError("GitHub API returned invalid JSON") from exc

    def search_issues_and_prs(
        self,
        repo: str,
        query: str,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Search issues and pull requests inside ``repo`` (hard-capped at ``limit <= 20``)."""
        slug = validate_repo_slug(repo)
        if not (1 <= limit <= 20):
            raise ValueError("limit must be between 1 and 20")
        cleaned_query = query.strip()
        if not cleaned_query or len(cleaned_query) > 256:
            raise ValueError("query must be between 1 and 256 characters")

        params = urlencode({"q": f"repo:{slug} {cleaned_query}", "per_page": str(limit)})
        payload = self._get_json(f"{_API_BASE}/search/issues?{params}")
        items = payload.get("items", []) if isinstance(payload, dict) else []
        results: list[dict[str, Any]] = []
        for raw in items[:limit]:
            if not isinstance(raw, dict):
                continue
            user_obj = raw.get("user")
            author = str(user_obj.get("login", "")) if isinstance(user_obj, dict) else ""
            body = str(raw.get("body") or "")
            results.append(
                {
                    "number": raw.get("number"),
                    "kind": "pr" if "pull_request" in raw else "issue",
                    "title": str(raw.get("title", ""))[:240],
                    "state": str(raw.get("state", "")),
                    "url": str(raw.get("html_url", "")),
                    "updated_at": str(raw.get("updated_at", "")),
                    "author": author,
                    "body_excerpt": body[:400],
                }
            )
        return results

    def list_recent_prs(
        self,
        repo: str,
        state: Literal["open", "closed", "all"] = "closed",
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """List recent pull requests in ``repo`` (hard-capped at ``limit <= 20``)."""
        slug = validate_repo_slug(repo)
        if not (1 <= limit <= 20):
            raise ValueError("limit must be between 1 and 20")
        params = urlencode(
            {"state": state, "sort": "updated", "direction": "desc", "per_page": str(limit)}
        )
        payload = self._get_json(f"{_API_BASE}/repos/{slug}/pulls?{params}")
        if not isinstance(payload, list):
            return []
        results: list[dict[str, Any]] = []
        for raw in payload[:limit]:
            if not isinstance(raw, dict):
                continue
            user_obj = raw.get("user")
            author = str(user_obj.get("login", "")) if isinstance(user_obj, dict) else ""
            results.append(
                {
                    "number": raw.get("number"),
                    "kind": "pr",
                    "title": str(raw.get("title", ""))[:240],
                    "state": str(raw.get("state", "")),
                    "merged_at": raw.get("merged_at"),
                    "url": str(raw.get("html_url", "")),
                    "updated_at": str(raw.get("updated_at", "")),
                    "author": author,
                    "body_excerpt": str(raw.get("body") or "")[:400],
                }
            )
        return results

    def list_recent_releases(
        self,
        repo: str,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """List recent releases in ``repo`` (hard-capped at ``limit <= 20``)."""
        slug = validate_repo_slug(repo)
        if not (1 <= limit <= 20):
            raise ValueError("limit must be between 1 and 20")
        params = urlencode({"per_page": str(limit)})
        payload = self._get_json(f"{_API_BASE}/repos/{slug}/releases?{params}")
        if not isinstance(payload, list):
            return []
        results: list[dict[str, Any]] = []
        for raw in payload[:limit]:
            if not isinstance(raw, dict):
                continue
            results.append(
                {
                    "id": raw.get("id"),
                    "tag_name": str(raw.get("tag_name", "")),
                    "name": str(raw.get("name") or raw.get("tag_name") or "")[:200],
                    "published_at": raw.get("published_at"),
                    "url": str(raw.get("html_url", "")),
                    "body_excerpt": str(raw.get("body") or "")[:400],
                }
            )
        return results
