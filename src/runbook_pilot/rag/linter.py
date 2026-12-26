"""Runbook linter verifying frontmatter, freshness TTL, secrets/PII, and local links."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from runbook_pilot.rag.chunker import (
    _is_closing_fence,
    _match_opening_fence,
    compute_freshness,
    parse_frontmatter,
    parse_runbook_text,
)
from runbook_pilot.security.redactor import SessionRedactor

_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_EXTERNAL_SCHEMES = ("http://", "https://", "mailto:", "tel:", "data:")

_REQUIRED_FRONTMATTER_FIELDS = (
    "runbook_id",
    "title",
    "service",
    "owner",
    "last_verified_date",
    "ttl_days",
)


class LintIssue(BaseModel):
    """Single validation finding reported by ``lint_runbooks``."""

    model_config = ConfigDict(extra="forbid")

    file: str
    severity: Literal["error", "warning"]
    code: str
    message: str


class LintReport(BaseModel):
    """Aggregated result of linting a runbooks directory."""

    model_config = ConfigDict(extra="forbid")

    files_checked: int = Field(ge=0)
    issues: list[LintIssue] = Field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == "warning")

    @property
    def ok(self) -> bool:
        return self.error_count == 0


def _strip_inline_code(line: str) -> str:
    """Remove CommonMark inline backtick code spans so examples are not linted as links."""
    out: list[str] = []
    idx = 0
    length = len(line)
    while idx < length:
        if line[idx] != "`":
            out.append(line[idx])
            idx += 1
            continue
        tick_end = idx
        while tick_end < length and line[tick_end] == "`":
            tick_end += 1
        ticks = line[idx:tick_end]
        close_idx = tick_end
        found = -1
        while close_idx < length:
            pos = line.find(ticks, close_idx)
            if pos == -1:
                break
            after = pos + len(ticks)
            before_ok = pos == tick_end or line[pos - 1] != "`"
            after_ok = after == length or line[after] != "`"
            if before_ok and after_ok:
                found = after
                break
            close_idx = pos + 1
        if found != -1:
            idx = found
        else:
            out.append(ticks)
            idx = tick_end
    return "".join(out)


def _iter_unquoted_markdown_links(body: str) -> list[str]:
    """Extract Markdown link targets while ignoring fenced and inline code."""
    targets: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in body.splitlines():
        if in_fence:
            if _is_closing_fence(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        opening = _match_opening_fence(line)
        if opening is not None:
            fence_char, fence_len = opening
            in_fence = True
            continue
        cleaned_line = _strip_inline_code(line)
        for match in _MD_LINK_RE.finditer(cleaned_line):
            targets.append(match.group(1).strip())
    return targets


def _check_local_links(md_path: Path, body: str, runbooks_dir: Path) -> list[LintIssue]:
    issues: list[LintIssue] = []
    root = runbooks_dir.resolve()
    for target in _iter_unquoted_markdown_links(body):
        lowered = target.lower()
        if lowered.startswith(_EXTERNAL_SCHEMES) or target.startswith("#"):
            continue
        path_part = target.split("#", 1)[0].split("?", 1)[0]
        if not path_part:
            continue
        candidate = (md_path.parent / path_part).resolve()
        # Allow local relative references inside repo or sibling docs, just verify existence.
        if not candidate.exists():
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="broken_link",
                    message=f"Broken relative link target: {target!r} (checked under {root.name})",
                )
            )
    return issues


def lint_runbooks(runbooks_dir: Path, as_of: date | None = None) -> LintReport:
    """Validate all Markdown runbooks in ``runbooks_dir`` without leaking secrets/PII."""
    if not runbooks_dir.is_dir():
        raise FileNotFoundError(f"Runbooks directory not found: {runbooks_dir}")

    md_files = sorted(runbooks_dir.glob("*.md"))
    redactor = SessionRedactor(session_id="runbook-linter")
    issues: list[LintIssue] = []
    seen_runbook_ids: dict[str, str] = {}

    for md_path in md_files:
        raw_text = md_path.read_text(encoding="utf-8")
        try:
            fm_raw, body = parse_frontmatter(raw_text)
        except ValueError as exc:
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="invalid_frontmatter",
                    message=str(exc),
                )
            )
            continue

        missing = [
            key
            for key in _REQUIRED_FRONTMATTER_FIELDS
            if key not in fm_raw or fm_raw[key] is None or str(fm_raw[key]).strip() == ""
        ]
        if missing:
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="missing_frontmatter",
                    message=f"Missing required frontmatter fields: {', '.join(missing)}",
                )
            )
            continue

        try:
            parsed = parse_runbook_text(raw_text, as_of=as_of)
        except ValidationError as exc:
            detail = "; ".join(
                f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}"
                for err in exc.errors()
            )
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="invalid_frontmatter",
                    message=detail,
                )
            )
            continue
        except ValueError as exc:
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="invalid_rb_ref",
                    message=str(exc),
                )
            )
            continue

        rb_id = parsed.frontmatter.runbook_id
        if rb_id in seen_runbook_ids:
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="duplicate_runbook_id",
                    message=(
                        f"Duplicate runbook_id {rb_id!r} "
                        f"(already defined in {seen_runbook_ids[rb_id]})"
                    ),
                )
            )
        else:
            seen_runbook_ids[rb_id] = md_path.name

        age_days, is_stale = compute_freshness(
            parsed.frontmatter.last_verified_date,
            parsed.frontmatter.ttl_days,
            as_of=as_of,
        )
        if is_stale:
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="warning",
                    code="stale_runbook",
                    message=(
                        f"Stale runbook: last verified {age_days} days ago "
                        f"(ttl_days={parsed.frontmatter.ttl_days}, "
                        f"last_verified_date={parsed.frontmatter.last_verified_date})"
                    ),
                )
            )

        # Scan both frontmatter values and body text; report counts only, never raw matches.
        _, fm_summary = redactor.redact_value(fm_raw, language=parsed.frontmatter.language)
        _, body_summary = redactor.redact_text(body, language=parsed.frontmatter.language)
        merged: dict[str, int] = dict(fm_summary.entities)
        for entity_type, count in body_summary.entities.items():
            merged[entity_type] = merged.get(entity_type, 0) + count
        if merged:
            summary_str = ", ".join(f"{k}={v}" for k, v in sorted(merged.items()))
            issues.append(
                LintIssue(
                    file=md_path.name,
                    severity="error",
                    code="secret_or_pii_detected",
                    message=f"Potential secrets/PII detected (redaction counts: {summary_str})",
                )
            )

        issues.extend(_check_local_links(md_path, body, runbooks_dir))

    return LintReport(files_checked=len(md_files), issues=issues)
