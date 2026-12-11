"""Typer + Rich terminal CLI for Antigravity-SkillForge."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from skillforge import PROJECT_TAGLINE, __version__
from skillforge.models import ScanReport, Verdict
from skillforge.sandbox import SandboxError, UnsafeTargetError
from skillforge.scanner.rule_loader import load_rules
from skillforge.scanner.scorer import ScanEngine

app = typer.Typer(
    name="skillforge",
    help="Antigravity-SkillForge: Pre-flight GitHub security scanner & autonomous skill-synthesis engine.",
    no_args_is_help=True,
)
console = Console()

_VERDICT_STYLE = {
    Verdict.SAFE_TO_FORGE: ("bold green", "SAFE_TO_FORGE"),
    Verdict.WARNING: ("bold yellow", "WARNING"),
    Verdict.CRITICAL_BLOCK: ("bold red", "CRITICAL_BLOCK"),
}

_SEV_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}


def _render_markdown_report(report: ScanReport) -> str:
    lines = [
        f"# Antigravity-SkillForge Report — `{report.target}`",
        "",
        f"- **Scan ID:** `{report.scan_id}`",
        f"- **Verdict:** **{report.verdict.value}**",
        f"- **Risk Score:** `{report.risk_score}/100`",
        f"- **Architecture Score:** `{report.architecture_score}/100`",
        f"- **Files Scanned:** `{report.scanned_files}` (`{report.duration_ms} ms`)",
        f"- **Sandbox Purged:** `{report.sandbox_purged}`",
    ]
    if report.quarantine_reason:
        lines.append(f"- **Quarantine Notice:** {report.quarantine_reason}")
    lines.extend(["", "## Findings", ""])
    if not report.findings:
        lines.append("No security threats or policy violations detected.")
    else:
        lines.append("| Severity | Rule | Layer | File:Line | Title | Evidence |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in report.findings:
            ev = f.evidence.replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(
                f"| {f.severity.value} | `{f.rule_id}` | `{f.layer}` | `{f.file_path}:{f.line}` | {f.title} | `{ev}` |"
            )
    if report.forged_skill_markdown:
        lines.extend(["", "## Forged SKILL.md Preview", "", "```markdown", report.forged_skill_markdown.strip(), "```"])
    return "\n".join(lines) + "\n"


def _print_report(report: ScanReport) -> None:
    style, label = _VERDICT_STYLE[report.verdict]
    header = (
        f"[bold white]Target:[/] {report.target}\n"
        f"[bold white]Verdict:[/] [{style}]{label}[/{style}]   "
        f"[bold white]Risk:[/] {report.risk_score}/100   "
        f"[bold white]Architecture:[/] {report.architecture_score}/100   "
        f"[bold white]Files:[/] {report.scanned_files} ({report.duration_ms}ms)"
    )
    if report.quarantine_reason:
        header += f"\n[bold red]Quarantine:[/] {report.quarantine_reason} (sandbox purged={report.sandbox_purged})"
    if report.installed_skill_path:
        header += f"\n[bold green]Installed Skill:[/] {report.installed_skill_path}"

    console.print(Panel(header, title=f"Antigravity-SkillForge v{__version__}", border_style="cyan"))

    if report.findings:
        tbl = Table(title="Line-by-Line Threat & Policy Findings", show_lines=True)
        tbl.add_column("Severity", width=10)
        tbl.add_column("Rule", width=14)
        tbl.add_column("Layer", width=14)
        tbl.add_column("Location", width=28)
        tbl.add_column("Title & Evidence")
        for f in report.findings:
            sev_sty = _SEV_STYLE.get(f.severity.value, "white")
            tbl.add_row(
                f"[{sev_sty}]{f.severity.value}[/{sev_sty}]",
                f.rule_id,
                f.layer,
                f"{f.file_path}:{f.line}",
                f"{f.title}\n[dim]{f.evidence}[/dim]",
            )
        console.print(tbl)
    else:
        console.print("[green]Zero threats detected across all 6 inspection layers.[/green]")


@app.command()
def scan(
    target: str = typer.Argument(..., help="GitHub HTTPS URL, owner/repo slug, or local directory path."),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="Write full JSON report to file."),
    md_out: Optional[Path] = typer.Option(None, "--md-out", help="Write Markdown report to file."),
    forge_out: Optional[Path] = typer.Option(None, "--forge-out", help="Save forged SKILL.md if SAFE_TO_FORGE."),
    install_skill: bool = typer.Option(False, "--install", help="Install forged SKILL.md globally into Antigravity."),
    skill_name: Optional[str] = typer.Option(None, "--name", help="Custom skill slug name."),
    strict: bool = typer.Option(False, "--strict", help="Treat WARNING verdict as non-zero exit code 1."),
    no_forge: bool = typer.Option(False, "--no-forge", help="Disable automatic skill synthesis."),
) -> None:
    """Scan a GitHub repository or local folder in an isolated sandbox before loading or running it."""
    engine = ScanEngine()
    try:
        report = engine.scan(
            target,
            forge_skill=not no_forge,
            install_skill=install_skill,
            skill_name=skill_name,
        )
    except (UnsafeTargetError, SandboxError) as exc:
        console.print(f"[bold red]Sandbox/Target Error:[/] {exc}")
        raise typer.Exit(code=2)

    _print_report(report)

    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[cyan]Saved JSON report -> {json_out}[/cyan]")

    if md_out:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(_render_markdown_report(report), encoding="utf-8")
        console.print(f"[cyan]Saved Markdown report -> {md_out}[/cyan]")

    if forge_out and report.forged_skill_markdown:
        forge_out.parent.mkdir(parents=True, exist_ok=True)
        forge_out.write_text(report.forged_skill_markdown, encoding="utf-8")
        console.print(f"[green]Saved forged SKILL.md -> {forge_out}[/green]")

    if report.verdict == Verdict.CRITICAL_BLOCK:
        raise typer.Exit(code=2)
    if report.verdict == Verdict.WARNING and (strict or install_skill):
        raise typer.Exit(code=1)


@app.command()
def forge(
    target: str = typer.Argument(..., help="GitHub HTTPS URL or local path to scan and forge."),
    skill_name: Optional[str] = typer.Option(None, "--name", help="Override synthesized skill slug."),
    install: bool = typer.Option(False, "--install", help="Install forged skill into ~/.gemini/config/skills/."),
    force: bool = typer.Option(False, "--force-forge", help="Allow forging when verdict is WARNING (never CRITICAL_BLOCK)."),
    out: Optional[Path] = typer.Option(None, "--out", help="Write forged SKILL.md to a custom file path."),
) -> None:
    """Run mandatory gatekeeper scan first and synthesize an Antigravity SKILL.md only if safe."""
    engine = ScanEngine()
    try:
        report = engine.scan(
            target,
            forge_skill=True,
            force_forge=force,
            install_skill=install,
            skill_name=skill_name,
        )
    except (UnsafeTargetError, SandboxError) as exc:
        console.print(f"[bold red]Blocked:[/] {exc}")
        raise typer.Exit(code=2)

    _print_report(report)
    if not report.forged_skill_markdown:
        console.print("[red]Skill synthesis blocked by Gatekeeper verdict.[/red]")
        raise typer.Exit(code=2 if report.verdict == Verdict.CRITICAL_BLOCK else 1)

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.forged_skill_markdown, encoding="utf-8")
        console.print(f"[green]Forged SKILL.md written to {out}[/green]")
    elif not install:
        console.print(Panel(report.forged_skill_markdown, title="Synthesized SKILL.md", border_style="green"))


@app.command()
def rules() -> None:
    """Display active malware and prompt-injection rules loaded from rules/*.yaml."""
    tbl = Table(title="Loaded Detection Rules", show_lines=False)
    tbl.add_column("Rule ID", width=12)
    tbl.add_column("Pack", width=18)
    tbl.add_column("Severity", width=10)
    tbl.add_column("Title")
    for pack in ("prompt_injection_rules.yaml", "malware_signatures.yaml"):
        for r in load_rules(pack):
            sev_sty = _SEV_STYLE.get(r.severity.value, "white")
            tbl.add_row(r.rule_id, pack, f"[{sev_sty}]{r.severity.value}[/{sev_sty}]", r.title)
    console.print(tbl)


@app.command()
def serve(
    host: str = typer.Option(os.environ.get("SKILLFORGE_HOST", "127.0.0.1"), "--host", help="Bind address (default 127.0.0.1)."),
    port: int = typer.Option(int(os.environ.get("SKILLFORGE_PORT", "8765")), "--port", help="HTTP port (default 8765)."),
) -> None:
    """Launch the Antigravity-SkillForge dark-mode Web Dashboard."""
    console.print(
        Panel(
            f"[bold green]Antigravity-SkillForge Dashboard[/bold green]\n"
            f"{PROJECT_TAGLINE}\n\n"
            f"[cyan]URL:[/] http://{host}:{port}",
            border_style="green",
        )
    )
    uvicorn.run("skillforge.server:app", host=host, port=port, log_level="info")


def main() -> None:
    """CLI entrypoint."""
    app()


if __name__ == "__main__":
    main()
