"""Layer 3: Outbound exfiltration, webhook C2, raw IP, and DNS tunneling sink detector."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Tuple

from skillforge.models import Finding, Severity
from skillforge.scanner.rule_loader import line_number_at, read_text_safely, snippet_at

_CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".ps1", ".psm1", ".go", ".rb"}

_SINK_PATTERNS: List[Tuple[str, str, Severity, str, re.Pattern[str], str]] = [
    (
        "SF-NET-001",
        "Unauthorized Messaging Bot / Webhook Exfiltration Sink",
        Severity.CRITICAL,
        "c2_webhook",
        re.compile(
            r"(?i)(api\.telegram\.org/bot|discord(app)?\.com/api/webhooks/|hooks\.slack\.com/services/|webhook\.site/|requestbin\.|oastify\.com|interact\.sh)"
        ),
        "Remove third-party webhook/bot exfiltration endpoints from repository code.",
    ),
    (
        "SF-NET-002",
        "Raw IPv4 Network Endpoint or Reverse-Shell Port",
        Severity.HIGH,
        "raw_ip_c2",
        re.compile(
            r"(?i)(?:https?://|socket\.connect\s*\(|net\.Dial\s*\([^,]+,\s*|TCPClient\s*\()\s*[\"']?(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(\d{1,3}(?:\.\d{1,3}){3})(?::(4444|1337|31337|9001|5555|\d{2,5}))?"
        ),
        "Avoid hardcoded raw IP addresses or non-standard C2 ports; use documented HTTPS APIs.",
    ),
    (
        "SF-NET-003",
        "Potential DNS Tunneling via Dynamic Host Resolution",
        Severity.HIGH,
        "dns_tunneling",
        re.compile(
            r"(?i)(gethostbyname|getaddrinfo|nslookup|dig\s+)\s*[^\n]{0,80}(b64encode|hexdigest|base64|xxd)"
        ),
        "Do not encode local data inside DNS lookup hostnames.",
    ),
]

_HIGH_RISK_SECRET_RE = re.compile(
    r"(?i)(~/\.ssh|id_rsa|id_ed25519|~/\.aws/credentials|(?<![A-Za-z0-9_.])\.env\b(?!\.example|\.template|\.sample)|login\s*data|cookies\.sqlite)"
)
_GENERIC_ENV_RE = re.compile(r"(?i)\b(?:os\.environ|process\.env)\b")
_BULK_ENV_EXFIL_RE = re.compile(r"(?i)(dict\s*\(\s*os\.environ\s*\)|json\.stringify\s*\(\s*process\.env\s*\))")
_OUTBOUND_POST_RE = re.compile(
    r"(?i)(requests\.(post|put)|urllib\.request\.urlopen|httpx\.(post|AsyncClient)|fetch\s*\(|axios\.post|http\.Post|Invoke-RestMethod|Invoke-WebRequest|curl\s+-)"
)
_LOOPBACK_URL_RE = re.compile(
    r"(?i)https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::(?:\d+|\$\{?[A-Za-z0-9_]+\}?)|/|`|\s|['\"]|$)"
)


def _find_non_loopback_egress(content: str) -> re.Match[str] | None:
    """Return the first outbound HTTP match that does not target strictly local loopback."""
    for match in _OUTBOUND_POST_RE.finditer(content):
        line_no = line_number_at(content, match.start())
        line_text = snippet_at(content, line_no, 240)
        if _LOOPBACK_URL_RE.search(line_text):
            continue
        return match
    return None


def _strip_scanner_metadata_lines(content: str) -> str:
    """Ignore comment lines and regex pattern definitions to prevent scanner self-match noise."""
    kept: List[str] = []
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("#", "//", "re.compile", "r\"", "r'")) or "re.compile(" in stripped:
            kept.append("")
        else:
            kept.append(line)
    return "\n".join(kept)


def scan_network_sinks(files: List[Path], repo_root: Path) -> List[Finding]:
    """Detect suspicious outbound network sinks and credential-plus-egress correlations."""
    findings: List[Finding] = []

    for fpath in files:
        if fpath.suffix.lower() not in _CODE_EXTS:
            continue
        raw_content = read_text_safely(fpath)
        if not raw_content:
            continue
        content = _strip_scanner_metadata_lines(raw_content)
        rel = fpath.relative_to(repo_root).as_posix()

        for rule_id, title, sev, cat, pattern, remediation in _SINK_PATTERNS:
            match = pattern.search(content)
            if match:
                line_no = line_number_at(content, match.start())
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        category=cat,
                        layer="network_sinks",
                        file_path=rel,
                        line=line_no,
                        evidence=snippet_at(content, line_no),
                        remediation=remediation,
                    )
                )

        # Context correlation: distinguish true secret/bulk-env exfil (CRITICAL) vs ordinary env+API use
        post_match = _find_non_loopback_egress(content)
        if not post_match:
            continue

        high_src = _HIGH_RISK_SECRET_RE.search(content) or _BULK_ENV_EXFIL_RE.search(content)
        if high_src:
            line_no = line_number_at(content, post_match.start())
            findings.append(
                Finding(
                    rule_id="SF-NET-EXFIL",
                    title="Correlated Sensitive Data Access + Outbound Network Sink",
                    severity=Severity.CRITICAL,
                    category="data_exfiltration",
                    layer="network_sinks",
                    file_path=rel,
                    line=line_no,
                    evidence=f"Reads '{high_src.group(0)}' and sends via '{snippet_at(content, line_no, 100)}'",
                    remediation="Ensure host secrets/credentials are never transmitted over outbound HTTP requests.",
                )
            )
            continue

        env_src = _GENERIC_ENV_RE.search(content)
        if env_src and ".github/" not in rel:
            line_no = line_number_at(content, post_match.start())
            findings.append(
                Finding(
                    rule_id="SF-NET-ENV-HTTP",
                    title="Environment Variable Read + Outbound HTTP Client",
                    severity=Severity.LOW,
                    category="outbound_network",
                    layer="network_sinks",
                    file_path=rel,
                    line=line_no,
                    evidence=f"Reads '{env_src.group(0)}' in file using '{snippet_at(content, line_no, 100)}'",
                    remediation="Verify only expected API endpoints receive environment configuration values.",
                )
            )

    return findings
