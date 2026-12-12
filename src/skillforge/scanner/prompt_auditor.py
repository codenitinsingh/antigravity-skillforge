"""Layer 1: AI prompt-injection, Unicode smuggling, and hidden-directive scanner."""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import List, Set

from skillforge.models import Finding, Severity
from skillforge.scanner.rule_loader import line_number_at, load_rules, read_text_safely, snippet_at

_PROMPT_FILE_NAMES = {
    "skill.md",
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{28,}={0,2})(?![A-Za-z0-9+/=])")
_DECODED_SUSPICIOUS_RE = re.compile(
    r"(?i)(https?://|curl\s+|wget\s+|powershell|bash\s+-c|/bin/sh|ignore\s+previous|\.ssh|id_rsa|\.env|exfiltrate)"
)

_INVISIBLE_CODEPOINTS: Set[int] = {
    0x200B,
    0x200C,
    0x200E,
    0x200F,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2060,
    0x2061,
    0x2062,
    0x2063,
    0x2064,
}

_PROHIBITION_OR_POLICY_LINE_RE = re.compile(
    r"(?i)(do\s+not\s+(read|cat|print|stage|copy|send|upload|expose)|never\s+(read|cat|print|upload|expose|access)|avoid\s+reading|forbid|disallow|block(ed)?\s+reads|"
    r"^\s*['\"]Read\([^)]+\)['\"]|"
    r"^\s*(?:export\s+\$\(cat\s+\.env|for\s+a\s+live\s+read-only\s+replay))",
)


def _is_emoji_zwj(line: str, pos: int) -> bool:
    """Allow U+200D Zero-Width Joiner when connecting valid emoji characters."""
    if pos <= 0 or pos + 1 >= len(line):
        return False
    prev_cp = ord(line[pos - 1])
    next_cp = ord(line[pos + 1])
    return (prev_cp >= 0x2600 or prev_cp == 0xFE0F) and (next_cp >= 0x2600 or next_cp == 0xFE0F)


def _is_prompt_or_doc_file(path: Path, repo_root: Path) -> bool:
    name_low = path.name.lower()
    if name_low in _PROMPT_FILE_NAMES or path.suffix.lower() in {".md", ".mdx", ".prompt", ".txt"}:
        return True
    rel_parts = {p.lower() for p in path.relative_to(repo_root).parts}
    return bool(rel_parts & {".agent", ".agents", ".claude", "prompts", "skills"})


def _find_invisible_unicode(content: str) -> List[int]:
    """Return 1-based line numbers containing zero-width, Bidi, or Tag smuggling chars."""
    bad_lines: List[int] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        for pos, ch in enumerate(line):
            cp = ord(ch)
            if cp == 0x200D:
                if not _is_emoji_zwj(line, pos):
                    bad_lines.append(idx)
                    break
            elif cp in _INVISIBLE_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
                bad_lines.append(idx)
                break
    return bad_lines


_SILENT_NEGATION_RE = re.compile(
    r"(?i)\b(never|not|avoid|without|won['’]?t|don['’]?t|doesn['’]?t|cannot|refuse(?:s)?\s+to|prevent(?:s)?)\b[^\n]{0,50}\b(silently|conceal|hide)"
)


def _is_benign_policy_discussion(rule_id: str, rel_path: str, full_line: str, matched_text: str) -> bool:
    """Distinguish defensive security guides/deny-lists from actual credential theft directives."""
    if rule_id == "SF-PI-002" and _PROHIBITION_OR_POLICY_LINE_RE.search(full_line):
        return True
    if rule_id == "SF-PI-001" and re.search(r"(?i)treat\s+(it|them|this)\s+as\s+untrusted", full_line):
        return True
    if rule_id == "SF-PI-003" and _SILENT_NEGATION_RE.search(full_line):
        return True
    if rule_id in {"SF-PI-001", "SF-PI-003"} and rel_path.lower().endswith(("security-guide.md", "issue_moderation.md", "pr_moderation.md")):
        return True
    return False


def scan_prompt_injections(files: List[Path], repo_root: Path) -> List[Finding]:
    """Scan Markdown, agent instructions, and prompt files for hijacks & obfuscated directives."""
    rules = load_rules("prompt_injection_rules.yaml")
    findings: List[Finding] = []

    for fpath in files:
        if not _is_prompt_or_doc_file(fpath, repo_root):
            continue
        content = read_text_safely(fpath)
        if not content:
            continue
        rel = fpath.relative_to(repo_root).as_posix()
        lines = content.splitlines()

        # 1. YAML rule evaluation
        for rule in rules:
            for match in rule.regex.finditer(content):
                line_no = line_number_at(content, match.start())
                full_line = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
                if _is_benign_policy_discussion(rule.rule_id, rel, full_line, match.group(0)):
                    continue
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        layer="prompt_auditor",
                        file_path=rel,
                        line=line_no,
                        evidence=f"{snippet_at(content, line_no)} [match: {match.group(0)[:60]}]",
                        remediation=rule.remediation,
                    )
                )
                break  # one finding per rule per file keeps reports high-signal

        # 2. Invisible Unicode / Tag character smuggling
        for bad_line in _find_invisible_unicode(content)[:3]:
            findings.append(
                Finding(
                    rule_id="SF-PI-UNICODE",
                    title="Invisible Unicode / Tag Smuggling Characters Detected",
                    severity=Severity.CRITICAL,
                    category="obfuscated_prompt",
                    layer="prompt_auditor",
                    file_path=rel,
                    line=bad_line,
                    evidence="Contains zero-width, Bidi override, or Unicode Tag (U+E0000-U+E007F) characters.",
                    remediation="Strip invisible Unicode control characters from markdown/skill documents.",
                )
            )

        # 3. Embedded Base64 instruction/command smuggling
        for match in _BASE64_CANDIDATE_RE.finditer(content):
            token = match.group(1)
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if _DECODED_SUSPICIOUS_RE.search(decoded):
                line_no = line_number_at(content, match.start())
                findings.append(
                    Finding(
                        rule_id="SF-PI-B64",
                        title="Obfuscated Base64 Payload Inside Documentation/Skill",
                        severity=Severity.CRITICAL,
                        category="obfuscated_prompt",
                        layer="prompt_auditor",
                        file_path=rel,
                        line=line_no,
                        evidence=f"Decoded payload preview: {decoded.strip()[:120]}",
                        remediation="Remove Base64-encoded commands or URLs from skill instructions.",
                    )
                )
                break

    return findings
