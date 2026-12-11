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

_SENSITIVE_SOURCE_RE = re.compile(
    r"(?i)(~/\.ssh|id_rsa|id_ed25519|~/\.aws/credentials|os\.environ|process\.env|\.env\b|login\s*data|cookies\.sqlite)"
)
_OUTBOUND_POST_RE = re.compile(
    r"(?i)(requests\.(post|put)|urllib\.request\.urlopen|httpx\.(post|AsyncClient)|fetch\s*\(|axios\.post|http\.Post|Invoke-RestMethod|Invoke-WebRequest|curl\s+-)"
)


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

        # Context correlation: reading sensitive credential sources AND making outbound HTTP calls
        src_match = _SENSITIVE_SOURCE_RE.search(content)
        post_match = _OUTBOUND_POST_RE.search(content)
        if src_match and post_match:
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
                    evidence=f"Reads '{src_match.group(0)}' and sends via '{snippet_at(content, line_no, 100)}'",
                    remediation="Ensure environment/credential paths are never transmitted over outbound HTTP requests.",
                )
            )

    return findings
