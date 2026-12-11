"""FastAPI backend + hardened single-page dark-mode Security & SkillForge UI server."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Dict, List

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from skillforge import PROJECT_TAGLINE, __version__
from skillforge.models import ScanReport, ScanRequest
from skillforge.sandbox import SandboxError, UnsafeTargetError
from skillforge.scanner.rule_loader import load_rules
from skillforge.scanner.scorer import ScanEngine

_WEB_INDEX = Path(__file__).resolve().parent / "web" / "index.html"
_MAX_HISTORY = 25
_SCAN_HISTORY: "OrderedDict[str, ScanReport]" = OrderedDict()

app = FastAPI(
    title="Antigravity-SkillForge",
    description=PROJECT_TAGLINE,
    version=__version__,
)
_engine = ScanEngine()


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next) -> Response:
    """Attach Zero-Trust browser security headers to every HTTP response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none';"
    )
    return response


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    """Serve the self-contained dark-mode Security & SkillForge UI."""
    if not _WEB_INDEX.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI asset not found.")
    return HTMLResponse(_WEB_INDEX.read_text(encoding="utf-8"))


@app.get("/api/health")
async def health() -> Dict[str, object]:
    """Return service status, version, tagline, and active rule counts."""
    malware_count = len(load_rules("malware_signatures.yaml"))
    prompt_count = len(load_rules("prompt_injection_rules.yaml"))
    return {
        "status": "ok",
        "service": "Antigravity-SkillForge",
        "version": __version__,
        "tagline": PROJECT_TAGLINE,
        "rules_loaded": {
            "malware_signatures": malware_count,
            "prompt_injection": prompt_count,
        },
        "sandbox_root": str(_engine.sandbox.sandbox_root),
    }


@app.get("/api/rules")
async def list_rules() -> Dict[str, List[Dict[str, str]]]:
    """List loaded static detection and prompt-injection rules."""
    out: List[Dict[str, str]] = []
    for pack in ("prompt_injection_rules.yaml", "malware_signatures.yaml"):
        for r in load_rules(pack):
            out.append(
                {
                    "id": r.rule_id,
                    "pack": pack,
                    "title": r.title,
                    "severity": r.severity.value,
                    "category": r.category,
                    "remediation": r.remediation,
                }
            )
    return {"rules": out}


@app.post("/api/scan", response_model=ScanReport)
async def run_scan(payload: ScanRequest) -> ScanReport:
    """Clone/stage target inside isolated sandbox, execute 6-layer audit, and return verdict."""
    try:
        report = _engine.scan(
            payload.target,
            forge_skill=payload.forge_skill,
            force_forge=payload.force_forge,
            install_skill=payload.install_skill,
            skill_name=payload.skill_name,
        )
    except UnsafeTargetError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except SandboxError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _SCAN_HISTORY[report.scan_id] = report
    while len(_SCAN_HISTORY) > _MAX_HISTORY:
        _SCAN_HISTORY.popitem(last=False)
    return report


@app.get("/api/scans")
async def list_scans() -> Dict[str, List[Dict[str, object]]]:
    """Return recent scan metadata summaries."""
    items = [
        {
            "scan_id": r.scan_id,
            "target": r.target,
            "verdict": r.verdict.value,
            "risk_score": r.risk_score,
            "architecture_score": r.architecture_score,
            "findings_count": len(r.findings),
            "timestamp_utc": r.timestamp_utc,
        }
        for r in reversed(_SCAN_HISTORY.values())
    ]
    return {"scans": items}


@app.get("/api/scans/{scan_id}", response_model=ScanReport)
async def get_scan(scan_id: str) -> ScanReport:
    """Retrieve a cached scan report by ID."""
    report = _SCAN_HISTORY.get(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    return report


@app.exception_handler(Exception)
async def safe_error_handler(_: Request, exc: Exception) -> JSONResponse:
    """Avoid leaking raw tracebacks on unexpected errors."""
    return JSONResponse(status_code=500, content={"detail": f"Internal scanner error: {type(exc).__name__}"})
