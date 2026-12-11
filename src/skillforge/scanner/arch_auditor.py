"""Layer 5: Architecture & documentation pattern auditor and Antigravity SKILL.md forge."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from skillforge.models import ArchitectureProfile, Finding
from skillforge.scanner.rule_loader import read_text_safely

_LANG_MAP = {
    ".py": "Python",
    ".go": "Go",
    ".rs": "Rust",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".svelte": "Svelte",
    ".astro": "Astro",
    ".sh": "Shell",
    ".ps1": "PowerShell",
}

_FRAMEWORK_HINTS = {
    "fastapi": "FastAPI",
    "typer": "Typer",
    "pydantic": "Pydantic",
    "hono": "Hono",
    "svelte": "SvelteKit",
    "astro": "Astro",
    "next": "Next.js",
    "react": "React",
    "tauri": "Tauri",
    "gin-gonic": "Gin",
    "go-playground/validator": "Go Validator",
}


def audit_architecture(
    files: List[Path],
    repo_root: Path,
    project_name: str,
    findings: List[Finding],
) -> ArchitectureProfile:
    """Evaluate repository modularity, documentation, testing, and security hygiene."""
    languages: Set[str] = set()
    frameworks: Set[str] = set()
    top_dirs: Set[str] = set()
    patterns: List[str] = []

    has_tests = False
    test_file_count = 0
    has_readme = False
    has_arch_doc = False
    has_docs_dir = False
    has_ci = False
    has_license = False
    has_security = False
    has_gitignore = False
    has_env_example = False
    has_modular_src = False

    for fpath in files:
        rel = fpath.relative_to(repo_root).as_posix()
        parts = fpath.relative_to(repo_root).parts
        low_rel = rel.lower()
        low_name = fpath.name.lower()

        if len(parts) > 1:
            top_dirs.add(parts[0] + "/")
        if parts[0].lower() in {"src", "core", "api", "pkg", "cmd", "internal"}:
            has_modular_src = True
        if parts[0].lower() in {"docs", "specs"}:
            has_docs_dir = True
        if low_rel.startswith(".github/workflows/") and fpath.suffix.lower() in {".yml", ".yaml"}:
            has_ci = True
        if low_name.startswith("readme"):
            has_readme = True
        if "architecture" in low_name or "design" in low_name:
            has_arch_doc = True
        if low_name.startswith("license"):
            has_license = True
        if low_name.startswith("security"):
            has_security = True
        if low_name == ".gitignore":
            has_gitignore = True
        if low_name == ".env.example":
            has_env_example = True

        if (
            "tests/" in low_rel
            or low_name.startswith("test_")
            or low_name.endswith(("_test.py", "_test.go", ".test.ts", ".spec.ts", ".test.js", ".spec.js"))
        ):
            has_tests = True
            test_file_count += 1

        lang = _LANG_MAP.get(fpath.suffix.lower())
        if lang:
            languages.add(lang)

        if low_name in {"pyproject.toml", "requirements.txt", "package.json", "go.mod", "cargo.toml"}:
            txt = (read_text_safely(fpath) or "").lower()
            for key, label in _FRAMEWORK_HINTS.items():
                if key in txt:
                    frameworks.add(label)

    # Pattern synthesis
    if has_modular_src:
        patterns.append("Modular Source Layout (`src/` / `internal/` separation)")
    if has_tests:
        patterns.append(f"Automated Verification Suite ({test_file_count} test file(s))")
    if has_ci:
        patterns.append("Automated CI/CD Pipeline (`.github/workflows/`)")
    if has_arch_doc or has_docs_dir:
        patterns.append("Pre-Code Architecture & Technical Documentation")
    if has_security or has_env_example:
        patterns.append("Zero-Trust Configuration Hygiene (`SECURITY.md` / `.env.example`)")

    # Deterministic 0-100 Architecture Quality Breakdown (25 pts x 4 pillars)
    modularity_pts = 0
    if has_modular_src:
        modularity_pts += 15
    if len(top_dirs) >= 2:
        modularity_pts += 5
    if len(files) >= 4:
        modularity_pts += 5

    docs_pts = 0
    if has_readme:
        docs_pts += 12
    if has_arch_doc or has_docs_dir:
        docs_pts += 8
    if has_license:
        docs_pts += 5

    testing_ci_pts = 0
    if has_tests:
        testing_ci_pts += 15 if test_file_count >= 1 else 10
    if has_ci:
        testing_ci_pts += 10

    sec_hygiene_pts = 25
    if not has_gitignore:
        sec_hygiene_pts -= 6
    if not has_security and not has_env_example:
        sec_hygiene_pts -= 4
    critical_or_high = sum(1 for f in findings if f.severity.value in {"CRITICAL", "HIGH"})
    sec_hygiene_pts = max(0, sec_hygiene_pts - critical_or_high * 8)

    quality_score = min(100, modularity_pts + docs_pts + testing_ci_pts + sec_hygiene_pts)

    return ArchitectureProfile(
        project_name=project_name,
        languages=sorted(languages),
        frameworks=sorted(frameworks),
        has_tests=has_tests,
        has_docs=has_readme or has_docs_dir,
        has_ci=has_ci,
        has_license=has_license,
        has_security_policy=has_security,
        has_gitignore=has_gitignore,
        file_count=len(files),
        test_file_count=test_file_count,
        directory_tree=sorted(top_dirs)[:12],
        patterns_detected=patterns,
        quality_score=quality_score,
        quality_breakdown={
            "modularity": modularity_pts,
            "documentation": docs_pts,
            "testing_and_ci": testing_ci_pts,
            "security_hygiene": sec_hygiene_pts,
        },
    )


def slugify_skill_name(name: str) -> str:
    """Produce a valid Antigravity lowercase hyphenated skill identifier."""
    slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return slug or "forged-skill"


def synthesize_skill_markdown(profile: ArchitectureProfile, target: str) -> Tuple[str, str]:
    """Synthesize a clean, verified Antigravity SKILL.md distilled from repository architecture."""
    skill_slug = slugify_skill_name(profile.project_name)
    langs_str = ", ".join(profile.languages) if profile.languages else "General"
    fw_str = ", ".join(profile.frameworks) if profile.frameworks else "Standard Library"
    dirs_md = "\n".join(f"- `{d}`" for d in profile.directory_tree) or "- Root module layout"
    patterns_md = "\n".join(f"- {p}" for p in profile.patterns_detected) or "- Clean single-module design"

    skill_md = f"""---
name: {skill_slug}
description: >-
  Engineering blueprint and architectural patterns distilled from {profile.project_name}
  ({langs_str}; Architecture Score {profile.quality_score}/100) verified clean by Antigravity-SkillForge.
---

# {profile.project_name} — Synthesized Engineering Skill

- **Verified Source:** `{target}`
- **Primary Languages:** {langs_str}
- **Detected Frameworks:** {fw_str}
- **Architecture Quality Score:** `{profile.quality_score}/100`

## Architectural Patterns to Reuse
{patterns_md}

## Modular Folder Layout
{dirs_md}

## Verification & Security Standards Observed
- **Automated Tests:** {"Present (" + str(profile.test_file_count) + " file(s))" if profile.has_tests else "Recommended to add under tests/"}
- **CI/CD Automation:** {"Configured (.github/workflows/)" if profile.has_ci else "Add security + test CI workflow"}
- **Secret & Hygiene Controls:** {".gitignore verified" if profile.has_gitignore else "Enforce .gitignore and .env.example"}

## Application Guidance
1. Mirror the modular boundary separation observed above before adding new features.
2. Preserve strict input validation and parameterized execution paths across all handlers.
3. Re-run the project's test suite and `skillforge scan` before merging or shipping changes.
"""
    return skill_slug, skill_md


def install_forged_skill(skill_slug: str, skill_markdown: str, skills_root: Optional[Path] = None) -> Path:
    """Install a verified synthesized SKILL.md into Antigravity's global skills folder."""
    root = skills_root or (Path.home() / ".gemini" / "config" / "skills")
    target_dir = root / skill_slug
    target_dir.mkdir(parents=True, exist_ok=True)
    out_file = target_dir / "SKILL.md"
    out_file.write_text(skill_markdown, encoding="utf-8")
    return out_file
