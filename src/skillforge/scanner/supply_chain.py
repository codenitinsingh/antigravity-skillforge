"""Layer 4: Hardcoded secrets, package lifecycle hooks, and dependency supply-chain audit."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Set, Tuple

from skillforge.models import Finding, Severity
from skillforge.scanner.rule_loader import line_number_at, read_text_safely, snippet_at

_SECRET_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("SF-SEC-AWS", "Hardcoded AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("SF-SEC-GH", "Hardcoded GitHub Personal Access Token", re.compile(r"\b(ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("SF-SEC-AI", "Hardcoded LLM / Cloud API Key", re.compile(r"\b(sk-ant-api03-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b")),
    ("SF-SEC-SLACK", "Hardcoded Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("SF-SEC-PEM", "Embedded Private Key Block", re.compile(r"-----BEGIN\s+(?:RSA|OPENSSH|EC|DSA|PGP)?\s*PRIVATE KEY-----")),
]

_PLACEHOLDER_HINTS = ("example", "your_", "placeholder", "dummy", "changeme", "xxxx", "<token>")

_RISKY_PKG_SCRIPT_RE = re.compile(
    r"(?i)(curl\s+|wget\s+|powershell|iex\b|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c|http://|https://|base64)"
)

_TYPOSQUAT_PACKAGES: Set[str] = {
    "colourama",
    "reqeusts",
    "requestss",
    "python3-dateutil",
    "jeilyfish",
    "crossenv",
    "cross-env.js",
    "pyyaml-env",
    "urllib4",
    "beautifulsoup",
    "tensorflow-gpu-malicious",
    "discord-py-v2",
    "fastapi-toolkit-unofficial",
    "eslint-scope-compromised",
    "event-stream-backdoor",
}


def scan_supply_chain(files: List[Path], repo_root: Path) -> List[Finding]:
    """Audit hardcoded secrets, package install hooks, and dependency manifests."""
    findings: List[Finding] = []

    for fpath in files:
        content = read_text_safely(fpath)
        if not content:
            continue
        rel = fpath.relative_to(repo_root).as_posix()
        low_name = fpath.name.lower()

        # 1. Hardcoded secret signatures (skip .env.example template placeholders)
        if low_name != ".env.example":
            for rule_id, title, regex in _SECRET_PATTERNS:
                match = regex.search(content)
                if match:
                    line_no = line_number_at(content, match.start())
                    line_txt = snippet_at(content, line_no).lower()
                    if any(hint in line_txt for hint in _PLACEHOLDER_HINTS):
                        continue
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            title=title,
                            severity=Severity.CRITICAL,
                            category="hardcoded_secret",
                            layer="supply_chain",
                            file_path=rel,
                            line=line_no,
                            evidence="[REDACTED SECRET MATCH]",
                            remediation="Remove hardcoded secret, rotate credentials immediately, and use environment variables.",
                        )
                    )

        # 2. package.json lifecycle hooks & suspicious deps
        if low_name == "package.json":
            findings.extend(_audit_package_json(content, rel))

        # 3. setup.py cmdclass / install-time code execution
        elif low_name == "setup.py":
            if re.search(r"\bcmdclass\s*=", content) and re.search(r"\b(subprocess|os\.system|urlopen|requests)\b", content):
                line_no = line_number_at(content, content.find("cmdclass"))
                findings.append(
                    Finding(
                        rule_id="SF-SC-SETUP",
                        title="Suspicious setup.py cmdclass Install-Time Code Execution",
                        severity=Severity.CRITICAL,
                        category="supply_chain_hook",
                        layer="supply_chain",
                        file_path=rel,
                        line=line_no,
                        evidence=snippet_at(content, line_no),
                        remediation="Do not execute shell commands or network requests inside setup.py cmdclass hooks.",
                    )
                )

        # 4. requirements*.txt typosquats & unverified URL deps
        elif low_name.startswith("requirements") and low_name.endswith(".txt"):
            findings.extend(_audit_requirements(content, rel))

    return findings


def _audit_package_json(content: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    try:
        pkg: Dict[str, object] = json.loads(content)
    except json.JSONDecodeError:
        return out

    scripts = pkg.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and _RISKY_PKG_SCRIPT_RE.search(cmd):
                out.append(
                    Finding(
                        rule_id="SF-SC-NPM-HOOK",
                        title=f"Suspicious npm Lifecycle Hook '{hook}'",
                        severity=Severity.CRITICAL,
                        category="supply_chain_hook",
                        layer="supply_chain",
                        file_path=rel,
                        line=1,
                        evidence=f'"{hook}": "{cmd[:120]}"',
                        remediation="Remove network fetches or inline shell execution from npm lifecycle scripts.",
                    )
                )

    for dep_section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = pkg.get(dep_section)
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            low_dep = str(name).lower()
            ver_str = str(ver)
            if low_dep in _TYPOSQUAT_PACKAGES:
                out.append(
                    Finding(
                        rule_id="SF-SC-TYPO",
                        title=f"Known Malicious / Typosquatted npm Package '{name}'",
                        severity=Severity.CRITICAL,
                        category="typosquat",
                        layer="supply_chain",
                        file_path=rel,
                        line=1,
                        evidence=f'"{name}": "{ver_str}"',
                        remediation="Replace suspected typosquatted package with the verified upstream package.",
                    )
                )
            elif ver_str.startswith(("http://", "git+http://")):
                out.append(
                    Finding(
                        rule_id="SF-SC-INSECURE-DEP",
                        title=f"Insecure Cleartext HTTP Dependency '{name}'",
                        severity=Severity.HIGH,
                        category="insecure_dependency",
                        layer="supply_chain",
                        file_path=rel,
                        line=1,
                        evidence=f'"{name}": "{ver_str}"',
                        remediation="Pin dependencies to verified registry versions rather than cleartext HTTP URLs.",
                    )
                )
    return out


def _audit_requirements(content: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    for idx, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("http://", "git+http://")):
            out.append(
                Finding(
                    rule_id="SF-SC-INSECURE-PIP",
                    title="Cleartext HTTP Pip Dependency URL",
                    severity=Severity.HIGH,
                    category="insecure_dependency",
                    layer="supply_chain",
                    file_path=rel,
                    line=idx,
                    evidence=line[:140],
                    remediation="Use PyPI pinned packages with hashes rather than cleartext HTTP URLs.",
                )
            )
            continue
        pkg_name = re.split(r"[=<>!~;\s\[]", line, maxsplit=1)[0].lower()
        if pkg_name in _TYPOSQUAT_PACKAGES:
            out.append(
                Finding(
                    rule_id="SF-SC-TYPO",
                    title=f"Known Malicious / Typosquatted Python Package '{pkg_name}'",
                    severity=Severity.CRITICAL,
                    category="typosquat",
                    layer="supply_chain",
                    file_path=rel,
                    line=idx,
                    evidence=line[:140],
                    remediation="Remove suspected typosquatted package and verify spelling against PyPI.",
                )
            )
    return out
