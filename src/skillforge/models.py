"""Pydantic data models for SkillForge scan verdicts, findings, and synthesized skills."""

from __future__ import annotations

from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Verdict(str, Enum):
    """Gatekeeper verdict governing whether a skill may be forged or blocked."""

    SAFE_TO_FORGE = "SAFE_TO_FORGE"
    WARNING = "WARNING"
    CRITICAL_BLOCK = "CRITICAL_BLOCK"


class Finding(BaseModel):
    """Single security or policy finding with exact file/line evidence."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    layer: str
    file_path: str
    line: int = 1
    evidence: str = ""
    remediation: str = ""


class ArchitectureProfile(BaseModel):
    """Evaluated software architecture, documentation, and testing profile."""

    project_name: str
    languages: List[str] = Field(default_factory=list)
    frameworks: List[str] = Field(default_factory=list)
    has_tests: bool = False
    has_docs: bool = False
    has_ci: bool = False
    has_license: bool = False
    has_security_policy: bool = False
    has_gitignore: bool = False
    file_count: int = 0
    test_file_count: int = 0
    directory_tree: List[str] = Field(default_factory=list)
    patterns_detected: List[str] = Field(default_factory=list)
    quality_score: int = 0
    quality_breakdown: Dict[str, int] = Field(default_factory=dict)


class ScanReport(BaseModel):
    """Complete security and architecture report returned by CLI and FastAPI."""

    scan_id: str
    target: str
    source_type: str
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    architecture_score: int = Field(ge=0, le=100)
    sandbox_purged: bool = False
    quarantine_reason: Optional[str] = None
    scanned_files: int = 0
    duration_ms: int = 0
    findings: List[Finding] = Field(default_factory=list)
    severity_counts: Dict[str, int] = Field(default_factory=dict)
    architecture: Optional[ArchitectureProfile] = None
    forged_skill_markdown: Optional[str] = None
    forged_skill_name: Optional[str] = None
    installed_skill_path: Optional[str] = None
    timestamp_utc: str


class ScanRequest(BaseModel):
    """Validated REST payload for POST /api/scan."""

    target: str = Field(..., min_length=1, max_length=512)
    forge_skill: bool = True
    force_forge: bool = False
    install_skill: bool = False
    skill_name: Optional[str] = Field(default=None, max_length=64)
