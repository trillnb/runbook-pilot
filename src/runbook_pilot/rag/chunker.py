"""Markdown runbook frontmatter parser and heading/code-fence-aware chunker."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from runbook_pilot.schemas import EVIDENCE_REF_RE, SERVICE_NAME_RE, RunbookChunk

_RUNBOOK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_NON_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_MULTI_DASH_RE = re.compile(r"-{2,}")

_CYRILLIC_TO_ASCII: dict[str, str] = {
    "\u0430": "a",
    "\u0431": "b",
    "\u0432": "v",
    "\u0433": "g",
    "\u0434": "d",
    "\u0435": "e",
    "\u0451": "yo",
    "\u0436": "zh",
    "\u0437": "z",
    "\u0438": "i",
    "\u0439": "y",
    "\u043a": "k",
    "\u043b": "l",
    "\u043c": "m",
    "\u043d": "n",
    "\u043e": "o",
    "\u043f": "p",
    "\u0440": "r",
    "\u0441": "s",
    "\u0442": "t",
    "\u0443": "u",
    "\u0444": "f",
    "\u0445": "kh",
    "\u0446": "ts",
    "\u0447": "ch",
    "\u0448": "sh",
    "\u0449": "shch",
    "\u044a": "",
    "\u044b": "y",
    "\u044c": "",
    "\u044d": "e",
    "\u044e": "yu",
    "\u044f": "ya",
}


class RunbookFrontmatter(BaseModel):
    """Validated YAML frontmatter contract for Markdown runbooks."""

    model_config = ConfigDict(extra="allow")

    runbook_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    service: str = Field(min_length=1, max_length=64)
    owner: str = Field(min_length=1, max_length=128)
    last_verified_date: str
    ttl_days: int = Field(default=90, ge=1, le=3650)
    tags: list[str] = Field(default_factory=list)
    language: Literal["en", "ru"] = "en"
    source_type: Literal["runbook", "approved_postmortem"] = "runbook"
    git_sha: str | None = None

    @field_validator("runbook_id")
    @classmethod
    def _validate_runbook_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _RUNBOOK_ID_RE.match(cleaned):
            raise ValueError(f"Invalid runbook_id: {value!r}")
        return cleaned

    @field_validator("service")
    @classmethod
    def _validate_service(cls, value: str) -> str:
        cleaned = value.strip()
        if not SERVICE_NAME_RE.match(cleaned):
            raise ValueError(f"Invalid service identifier: {value!r}")
        return cleaned

    @field_validator("last_verified_date", mode="before")
    @classmethod
    def _validate_date(cls, value: Any) -> str:
        if isinstance(value, date) and not isinstance(value, datetime):
            return value.isoformat()
        if isinstance(value, str):
            cleaned = value.strip()
            date.fromisoformat(cleaned)
            return cleaned
        raise ValueError("last_verified_date must be an ISO YYYY-MM-DD date string or date")

    @field_validator("tags", mode="before")
    @classmethod
    def _normalize_tags(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("tags must be a list of strings")
        return [str(item).strip() for item in value if str(item).strip()]


@dataclass(frozen=True, slots=True)
class ParsedRunbook:
    """Frontmatter, body, and chunk list extracted from a Markdown runbook."""

    frontmatter: RunbookFrontmatter
    body: str
    chunks: list[RunbookChunk]


def parse_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
    """Extract YAML frontmatter mapping and Markdown body from raw text."""
    text = raw_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if not text.startswith("---\n"):
        raise ValueError("Missing opening YAML frontmatter delimiter '---'")

    rest = text[4:]
    closing_idx = rest.find("\n---\n")
    if closing_idx != -1:
        fm_raw = rest[:closing_idx]
        body = rest[closing_idx + 5 :]
    elif rest.endswith("\n---"):
        fm_raw = rest[:-4]
        body = ""
    elif rest == "---":
        fm_raw = ""
        body = ""
    else:
        raise ValueError("Missing closing YAML frontmatter delimiter '---'")

    try:
        loaded = yaml.safe_load(fm_raw)
    except yaml.YAMLError as exc:
        raise ValueError(f"Malformed YAML frontmatter: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError("YAML frontmatter must be a key-value mapping")
    return loaded, body


def compute_freshness(
    last_verified_date: str,
    ttl_days: int,
    as_of: date | None = None,
) -> tuple[int, bool]:
    """Return ``(age_days, is_stale)`` relative to ``as_of`` (default UTC today)."""
    reference = datetime.now(UTC).date() if as_of is None else as_of
    verified = date.fromisoformat(last_verified_date.strip())
    age_days = max(0, (reference - verified).days)
    return age_days, age_days > ttl_days


def slugify_section(heading: str) -> str:
    """Convert an EN/RU Markdown heading into a strict ASCII ``[a-z0-9_-]`` slug."""
    lowered = heading.strip().lower()
    transliterated = "".join(_CYRILLIC_TO_ASCII.get(ch, ch) for ch in lowered)
    slug = _NON_SLUG_RE.sub("-", transliterated)
    slug = _MULTI_DASH_RE.sub("-", slug).strip("-_")
    return slug or "overview"


def _match_opening_fence(line: str) -> tuple[str, int] | None:
    """Return ``(fence_char, fence_len)`` for a CommonMark opening code fence."""
    fence_match = _FENCE_OPEN_RE.match(line)
    if fence_match is None:
        return None
    marker = fence_match.group(1)
    fence_char = marker[0]
    info_string = line[fence_match.end() :]
    if fence_char == "`" and "`" in info_string:
        # Per CommonMark, backtick fence info strings cannot contain backticks.
        return None
    return fence_char, len(marker)


def _is_closing_fence(line: str, fence_char: str, fence_len: int) -> bool:
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return False
    if not stripped.startswith(fence_char * fence_len):
        return False
    trailing = stripped.lstrip(fence_char)
    return trailing.strip() == ""


def _split_sections(body: str) -> list[tuple[str, str]]:
    """Split Markdown body on ``##`` and ``###`` headings outside fenced code blocks."""
    sections: list[tuple[str, str]] = []
    current_lines: list[str] = []
    current_heading = "Overview"
    current_h2: str | None = None
    in_fence = False
    fence_char = ""
    fence_len = 0

    def _flush() -> None:
        text = "\n".join(current_lines).strip()
        if text:
            sections.append((current_heading, text))

    for line in body.splitlines():
        if in_fence:
            current_lines.append(line)
            if _is_closing_fence(line, fence_char, fence_len):
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue

        opening = _match_opening_fence(line)
        if opening is not None:
            fence_char, fence_len = opening
            in_fence = True
            current_lines.append(line)
            continue

        heading_match = _HEADING_RE.match(line)
        if heading_match is not None:
            level = len(heading_match.group(1))
            title = heading_match.group(2).strip()
            if level == 1:
                # Top-level H1 belongs to document title; do not start a new section.
                continue
            if level == 2:
                _flush()
                current_lines = []
                current_h2 = title
                current_heading = title
                continue
            if level == 3:
                _flush()
                current_lines = []
                current_heading = f"{current_h2} / {title}" if current_h2 else title
                continue

        current_lines.append(line)

    _flush()
    return sections


def parse_runbook_text(
    raw_text: str,
    *,
    as_of: date | None = None,
) -> ParsedRunbook:
    """Parse raw Markdown runbook text into validated frontmatter, body, and chunks."""
    fm_dict, body = parse_frontmatter(raw_text)
    fm = RunbookFrontmatter.model_validate(fm_dict)
    age_days, is_stale = compute_freshness(fm.last_verified_date, fm.ttl_days, as_of=as_of)

    raw_sections = _split_sections(body)
    if not raw_sections:
        fallback_content = body.strip() or fm.title
        raw_sections = [("Overview", fallback_content)]

    chunks: list[RunbookChunk] = []
    seen_slugs: dict[str, int] = {}
    for section_title, content in raw_sections:
        base_slug = slugify_section(section_title)
        count = seen_slugs.get(base_slug, 0) + 1
        seen_slugs[base_slug] = count
        slug = base_slug if count == 1 else f"{base_slug}-{count}"
        rb_ref = f"{fm.runbook_id}#{slug}"
        if not EVIDENCE_REF_RE.match(f"RB:{rb_ref}"):
            raise ValueError(f"Generated rb_ref violates EVIDENCE_REF_RE: {rb_ref!r}")
        chunks.append(
            RunbookChunk(
                rb_ref=rb_ref,
                runbook_id=fm.runbook_id,
                title=fm.title,
                section=section_title,
                service=fm.service,
                content=content,
                owner=fm.owner,
                last_verified_date=fm.last_verified_date,
                ttl_days=fm.ttl_days,
                age_days=age_days,
                is_stale=is_stale,
                source_type=fm.source_type,
                rrf_score=0.0,
                git_sha=fm.git_sha,
            )
        )

    return ParsedRunbook(frontmatter=fm, body=body, chunks=chunks)


def parse_runbook_file(path: Path, *, as_of: date | None = None) -> ParsedRunbook:
    """Read and parse a Markdown runbook file from disk."""
    raw_text = path.read_text(encoding="utf-8")
    return parse_runbook_text(raw_text, as_of=as_of)


def chunk_markdown_text(raw_text: str, *, as_of: date | None = None) -> list[RunbookChunk]:
    """Convenience helper returning only chunks from raw Markdown runbook text."""
    return parse_runbook_text(raw_text, as_of=as_of).chunks


def chunk_markdown(path: Path, *, as_of: date | None = None) -> list[RunbookChunk]:
    """Convenience helper returning only chunks from a Markdown runbook file."""
    return parse_runbook_file(path, as_of=as_of).chunks
