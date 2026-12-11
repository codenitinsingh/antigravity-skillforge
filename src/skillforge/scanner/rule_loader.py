"""Shared YAML detection rule loader and safe regex compiler."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import List, Optional, Pattern

import yaml

from skillforge.models import Severity


@dataclass(frozen=True)
class CompiledRule:
    """Pre-compiled YAML detection signature."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    languages: List[str]
    regex: Pattern[str]
    remediation: str


def get_rules_dir() -> Path:
    """Locate rules/ directory via env override or package root."""
    override = os.environ.get("SKILLFORGE_RULES_DIR", "").strip()
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[3] / "rules"


@lru_cache(maxsize=8)
def load_rules(filename: str) -> List[CompiledRule]:
    """Load and compile YAML detection rules with caching."""
    rule_path = get_rules_dir() / filename
    if not rule_path.exists():
        return []
    raw = yaml.safe_load(rule_path.read_text(encoding="utf-8")) or {}
    compiled: List[CompiledRule] = []
    for item in raw.get("rules", []):
        pattern_text = item.get("pattern", "")
        if not pattern_text:
            continue
        langs = [str(x).lower() for x in item.get("languages", [])]
        compiled.append(
            CompiledRule(
                rule_id=str(item["id"]),
                title=str(item["title"]),
                severity=Severity(str(item.get("severity", "HIGH")).upper()),
                category=str(item.get("category", "security")),
                languages=langs,
                regex=re.compile(pattern_text),
                remediation=str(item.get("remediation", "")),
            )
        )
    return compiled


def read_text_safely(path: Path) -> Optional[str]:
    """Read UTF-8 text file safely, skipping non-text files."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def line_number_at(content: str, offset: int) -> int:
    """Convert character offset into 1-based line number."""
    return content.count("\n", 0, max(0, offset)) + 1


def snippet_at(content: str, line_no: int, max_len: int = 160) -> str:
    """Extract compact, single-line evidence snippet around line_no."""
    lines = content.splitlines()
    if 1 <= line_no <= len(lines):
        text = lines[line_no - 1].strip()
        return text[:max_len] + ("..." if len(text) > max_len else "")
    return ""
