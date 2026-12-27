"""Sandboxed read-only connector for local ``.jsonl`` and plaintext ``.log`` files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from runbook_pilot.security.policy import PolicyViolationError

_ALLOWED_SUFFIXES = frozenset({".jsonl", ".log"})
_PLAIN_LOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<level>DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL)\s+"
    r"(?P<service>[a-z0-9][a-z0-9_-]{0,63})\s+"
    r"(?P<message>.*)$",
    re.IGNORECASE,
)


def _parse_cursor(cursor: str | None) -> int:
    if cursor is None or not cursor.strip():
        return 0
    raw = cursor.strip()
    if raw.startswith("offset:"):
        raw = raw[len("offset:") :]
    if not raw.isdigit():
        raise ValueError(f"Invalid pagination cursor: {cursor!r}")
    return int(raw)


def _normalize_level(raw: str) -> str:
    upper = raw.strip().upper()
    if upper == "WARNING":
        return "WARN"
    if upper == "CRITICAL":
        return "ERROR"
    if upper in {"DEBUG", "INFO", "WARN", "ERROR"}:
        return upper
    return "INFO"


class LocalLogConnector:
    """Strictly sandboxed reader for ``.jsonl`` and ``.log`` files under ``base_dir``."""

    def __init__(
        self,
        base_dir: Path = Path("data/local_logs"),
        *,
        max_file_bytes: int = 5_242_880,
        max_lines_scanned: int = 5_000,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.max_file_bytes = max_file_bytes
        self.max_lines_scanned = max_lines_scanned

    def _resolve_safe_file(self, filename: str) -> Path:
        if not filename or "\x00" in filename:
            raise PolicyViolationError("Invalid empty or null-byte filename")
        if "/" in filename or "\\" in filename or ".." in filename:
            raise PolicyViolationError(f"Path traversal forbidden in log filename: {filename!r}")
        if ":" in filename:
            raise PolicyViolationError(f"Drive or scheme prefix forbidden: {filename!r}")

        root = self.base_dir.resolve()
        candidate = (root / filename).resolve()
        if not candidate.is_relative_to(root) or candidate == root:
            raise PolicyViolationError(f"Resolved path escapes local_logs_dir: {filename!r}")
        if candidate.suffix.lower() not in _ALLOWED_SUFFIXES:
            raise PolicyViolationError(
                f"Disallowed log file extension {candidate.suffix!r}; expected .jsonl or .log"
            )
        if not candidate.exists() or not candidate.is_file():
            raise FileNotFoundError(f"Local log file not found: {filename!r}")
        return candidate

    def list_files(self) -> list[dict[str, Any]]:
        """List readable ``.jsonl`` and ``.log`` files directly inside ``base_dir``."""
        if not self.base_dir.is_dir():
            return []
        root = self.base_dir.resolve()
        files: list[dict[str, Any]] = []
        for entry in sorted(self.base_dir.iterdir(), key=lambda p: p.name):
            if entry.suffix.lower() not in _ALLOWED_SUFFIXES:
                continue
            try:
                resolved = entry.resolve()
            except OSError:
                continue
            # Reject symlinks escaping local_logs_dir or pointing to disallowed extensions.
            if (
                not resolved.is_relative_to(root)
                or not resolved.is_file()
                or resolved.suffix.lower() not in _ALLOWED_SUFFIXES
            ):
                continue
            stat = resolved.stat()
            files.append(
                {
                    "name": entry.name,
                    "size_bytes": stat.st_size,
                    "format": resolved.suffix.lower().lstrip("."),
                }
            )
        return files

    def _parse_line(
        self,
        raw_line: str,
        *,
        stem: str,
        line_no: int,
        is_jsonl: bool,
    ) -> dict[str, Any]:
        if is_jsonl:
            try:
                parsed = json.loads(raw_line)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                return {
                    "log_id": str(parsed.get("log_id") or f"{stem}-{line_no:04d}"),
                    "ts": str(parsed.get("ts") or parsed.get("timestamp") or ""),
                    "service": str(parsed.get("service") or stem),
                    "level": _normalize_level(str(parsed.get("level") or "INFO")),
                    "message": str(parsed.get("message") or parsed.get("msg") or raw_line)[:1024],
                    "trace_id": parsed.get("trace_id"),
                    "deployment_id": parsed.get("deployment_id"),
                }

        match = _PLAIN_LOG_RE.match(raw_line)
        if match is not None:
            return {
                "log_id": f"{stem}-{line_no:04d}",
                "ts": match.group("ts"),
                "service": match.group("service").lower(),
                "level": _normalize_level(match.group("level")),
                "message": match.group("message")[:1024],
                "trace_id": None,
                "deployment_id": None,
            }

        return {
            "log_id": f"{stem}-{line_no:04d}",
            "ts": "",
            "service": stem,
            "level": "INFO",
            "message": raw_line[:1024],
            "trace_id": None,
            "deployment_id": None,
        }

    def read_file(
        self,
        filename: str,
        *,
        query: str | None = None,
        limit: int = 25,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], int, str | None, bool, str]:
        """Read and paginate a sandboxed local log file.

        Returns ``(entries, total_matched, next_cursor, truncated, fmt)``.
        """
        if not (1 <= limit <= 50):
            raise ValueError("limit must be between 1 and 50")
        offset = _parse_cursor(cursor)
        path = self._resolve_safe_file(filename)
        if path.stat().st_size > self.max_file_bytes:
            raise PolicyViolationError(
                f"Log file {filename!r} exceeds max_file_bytes ({self.max_file_bytes})"
            )

        is_jsonl = path.suffix.lower() == ".jsonl"
        fmt = "jsonl" if is_jsonl else "log"
        stem = re.sub(r"[^A-Za-z0-9_-]+", "-", path.stem)[:32] or "local"
        q_lower = query.strip().lower() if query and query.strip() else None

        matched: list[dict[str, Any]] = []
        scanned = 0
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, raw in enumerate(handle, start=1):
                if scanned >= self.max_lines_scanned:
                    break
                text = raw.strip()
                if not text:
                    continue
                scanned += 1
                entry = self._parse_line(text, stem=stem, line_no=line_no, is_jsonl=is_jsonl)
                if q_lower is not None and q_lower not in entry["message"].lower():
                    continue
                matched.append(entry)

        total_matched = len(matched)
        page = matched[offset : offset + limit]
        truncated = (offset + limit) < total_matched
        next_cursor = f"offset:{offset + limit}" if truncated else None
        return page, total_matched, next_cursor, truncated, fmt
