"""Unified ScanEngine orchestrating all 6 layers, scoring, sandbox purge, and skill forging."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional

from skillforge.models import Finding, ScanReport, Severity, Verdict
from skillforge.sandbox import SandboxManager
from skillforge.scanner.arch_auditor import (
    audit_architecture,
    install_forged_skill,
    synthesize_skill_markdown,
)
from skillforge.scanner.ast_analyzer import scan_ast_and_malware
from skillforge.scanner.network_sinks import scan_network_sinks
from skillforge.scanner.prompt_auditor import scan_prompt_injections
from skillforge.scanner.supply_chain import scan_supply_chain

_WEIGHTS: Dict[Severity, int] = {
    Severity.CRITICAL: 50,
    Severity.HIGH: 25,
    Severity.MEDIUM: 8,
    Severity.LOW: 2,
    Severity.INFO: 0,
}

ProgressCallback = Callable[[str, int], None]


def compute_risk_score(findings: List[Finding]) -> int:
    """Compute bounded 0-100 risk score, capping MEDIUM/LOW-only lint stacking at 35."""
    high_crit = sum(_WEIGHTS.get(f.severity, 0) for f in findings if f.severity in {Severity.CRITICAL, Severity.HIGH})
    med_low = min(35, sum(_WEIGHTS.get(f.severity, 0) for f in findings if f.severity in {Severity.MEDIUM, Severity.LOW}))
    return min(100, high_crit + med_low)


def determine_verdict(findings: List[Finding], risk_score: int) -> Verdict:
    """Determine strict gatekeeper verdict from findings and risk score."""
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    has_high = any(f.severity == Severity.HIGH for f in findings)
    if has_critical or risk_score >= 50:
        return Verdict.CRITICAL_BLOCK
    if has_high or risk_score >= 15:
        return Verdict.WARNING
    return Verdict.SAFE_TO_FORGE


class ScanEngine:
    """Main pre-flight scanning and autonomous skill-forging orchestrator."""

    def __init__(self, sandbox_manager: Optional[SandboxManager] = None) -> None:
        self.sandbox = sandbox_manager or SandboxManager()

    def scan(
        self,
        target: str,
        *,
        forge_skill: bool = True,
        force_forge: bool = False,
        install_skill: bool = False,
        skill_name: Optional[str] = None,
        isolate_local: bool = True,
        skills_root: Optional[Path] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> ScanReport:
        """Clone/stage target in sandbox, run all security layers, enforce verdict, and forge if safe."""
        started = time.perf_counter()

        def emit(stage: str, pct: int) -> None:
            if progress_cb:
                progress_cb(stage, pct)

        emit("Validating target & isolating sandbox", 10)
        session = self.sandbox.prepare(target, isolate_local=isolate_local)
        quarantine_reason: Optional[str] = None
        forged_md: Optional[str] = None
        forged_name: Optional[str] = None
        installed_path: Optional[str] = None

        try:
            safe_files, sandbox_findings = self.sandbox.iter_safe_files(session.repo_root)
            findings: List[Finding] = list(sandbox_findings)

            emit("Layer 1: Auditing prompts & markdown for AI hijacks", 25)
            findings.extend(scan_prompt_injections(safe_files, session.repo_root))

            emit("Layer 2: Running multi-language AST, Bandit & malware rules", 45)
            findings.extend(scan_ast_and_malware(safe_files, session.repo_root))

            emit("Layer 3: Detecting outbound C2 & data exfiltration sinks", 65)
            findings.extend(scan_network_sinks(safe_files, session.repo_root))

            emit("Layer 4: Auditing secrets & dependency supply chain", 80)
            findings.extend(scan_supply_chain(safe_files, session.repo_root))

            findings.sort(
                key=lambda item: (
                    ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(item.severity.value),
                    item.file_path,
                    item.line,
                )
            )
            risk_score = compute_risk_score(findings)
            verdict = determine_verdict(findings, risk_score)

            emit("Layer 5: Auditing architecture & documentation quality", 90)
            profile = audit_architecture(safe_files, session.repo_root, session.repo_slug, findings)

            if verdict == Verdict.CRITICAL_BLOCK:
                quarantine_reason = (
                    f"Blocked by Gatekeeper: Risk Score {risk_score}/100 with "
                    f"{sum(1 for f in findings if f.severity == Severity.CRITICAL)} CRITICAL finding(s)."
                )
                self.sandbox.purge(session)
            elif forge_skill and (verdict == Verdict.SAFE_TO_FORGE or (verdict == Verdict.WARNING and force_forge)):
                emit("Forging verified Antigravity SKILL.md", 95)
                if skill_name:
                    profile.project_name = skill_name
                forged_name, forged_md = synthesize_skill_markdown(profile, session.target)
                if install_skill:
                    saved = install_forged_skill(forged_name, forged_md, skills_root=skills_root)
                    installed_path = str(saved)
        finally:
            # Ensure ephemeral sandbox directories never leak on disk even after safe scans
            if session.is_ephemeral and not session.purged:
                self.sandbox.purge(session)

        counts = {sev.value: sum(1 for f in findings if f.severity == sev) for sev in Severity}
        elapsed_ms = max(1, int((time.perf_counter() - started) * 1000))
        emit("Scan complete", 100)

        return ScanReport(
            scan_id=session.scan_id,
            target=session.target,
            source_type=session.source_type,
            verdict=verdict,
            risk_score=risk_score,
            architecture_score=profile.quality_score,
            sandbox_purged=session.purged,
            quarantine_reason=quarantine_reason,
            scanned_files=len(safe_files),
            duration_ms=elapsed_ms,
            findings=findings,
            severity_counts=counts,
            architecture=profile,
            forged_skill_markdown=forged_md,
            forged_skill_name=forged_name,
            installed_skill_path=installed_path,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
        )
