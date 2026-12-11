# Architecture & Threat Model — Antigravity-SkillForge

> **"An autonomous skill-ingestion and pre-flight scanning engine built by Nitin Singh. Automatically scans GitHub repositories, audits architecture & documentation patterns, and trains AI agents (like Antigravity) with industrial-grade engineering skills."**

---

## 1. System Overview & Zero-Bloat Stack Justification

Antigravity-SkillForge enforces **Zero-Trust Pre-Flight Verification** before any external GitHub repository, `SKILL.md`, or MCP server enters an AI coding agent's active context.

| Component | Chosen Tech | Resource Footprint | Why Chosen |
| :--- | :--- | :--- | :--- |
| **Core Engine & AST** | Python `3.9+` (`ast`, `re`, `bandit`) | ~35–50 MB RAM | Native Python AST walker + Bandit integration with zero JVM/Node/Conda overhead |
| **CLI** | `Typer` + `Rich` | <1s cold scan | Structured severity tables, JSON/Markdown export, deterministic exit codes (`0`/`1`/`2`) |
| **Local API & UI** | `FastAPI` + `Uvicorn` + Vanilla HTML/CSS/JS | ~45–65 MB RAM | Zero Node/Webpack build artifacts; CSP-locked `127.0.0.1:8765` single-page app |
| **Rule Catalog** | `PyYAML` Semgrep-style rules | <100 KB on disk | Human-auditable multi-language signatures in `rules/*.yaml` |
| **Package Manager** | `uv` | ~40 MB `.venv` | Fast, isolated environment without Conda or global dependency pollution |

---

## 2. End-to-End Execution Pipeline

```mermaid
flowchart TD
    User["User asks Antigravity to learn/import a GitHub repo or SKILL.md"] --> Hook["Antigravity PreInvocation Hook + AGENTS.md Gatekeeper"]
    Hook --> Sandbox["Isolated Sandbox Clone (/tmp/skillforge_sandbox)"]
    Sandbox --> L1["Layer 1: Prompt Injection & Hidden Instruction Auditor"]
    Sandbox --> L2["Layer 2: Multi-Language AST, Bandit & Malware Signature Analyzer"]
    Sandbox --> L3["Layer 3: Outbound Exfiltration & C2 Sink Detector"]
    Sandbox --> L4["Layer 4: Secrets & Supply-Chain Hook Auditor"]
    L1 & L2 & L3 & L4 --> Scorer["Risk & Quality Scorer (0-100) + Verdict Engine"]
    Scorer -- "CRITICAL_BLOCK (Risk >= 50 or Critical Finding)" --> Purge["Immediately Purge Sandbox + Print Line-by-Line Threat Report"]
    Scorer -- "WARNING (Risk 15-49)" --> Review["Hold Skill Synthesis + Surface Warnings to User"]
    Scorer -- "SAFE_TO_FORGE (Risk < 15 & 0 High/Critical)" --> L5["Layer 5: Architecture & Docs Auditor -> Synthesize SKILL.md"]
    L5 --> Install["Register Safe Skill in Antigravity & Report Summary"]
```

---

## 3. Sandbox & SSRF Hardening (`src/skillforge/sandbox.py`)

1. **Allowlisted Remote Sources:** Accepts only `https://github.com/<owner>/<repo>` (or `owner/repo` shorthand normalized to HTTPS) plus explicitly provided local directory paths for offline auditing. Rejects `file://`, `ssh://`, `ext::`, private IPv4/loopback/link-local hosts (`169.254.169.254`), and leading `-` option injection.
2. **Hardened `git clone` Invocation:** Runs `subprocess.run` with `shell=False` and explicit safety flags:
   - `--depth 1`
   - `--no-recurse-submodules`
   - `-c core.hooksPath=/dev/null`
   - `-c protocol.file.allow=never`
   - `-c submodule.recurse=false`
   - `--` argument terminator before `<url>` and `<dest>`.
3. **Symlink Traversal Containment:** Every discovered file path is resolved (`Path.resolve()`) and asserted to remain strictly inside the sandbox root (`is_relative_to` / parent boundary check). Escaping symlinks are skipped and recorded as a `HIGH` security finding.
4. **Automatic Quarantine Purge:** When the verdict is `CRITICAL_BLOCK`, the temporary sandbox tree is immediately deleted (`shutil.rmtree(..., ignore_errors=False)` with read-only Windows git object permission handler) so dangerous code never lingers on disk.

---

## 4. STRIDE Threat Model Summary

| Threat Category | Attack Vector | Mitigation in SkillForge |
| :--- | :--- | :--- |
| **Spoofing** | Fake `[SYSTEM]` / `<system>` prompt tags in `SKILL.md` | Layer 1 flags XML/bracket role tags, HTML comment payloads, and invisible Unicode controls (`U+200B..U+202E`, `U+E0000..U+E007F`). |
| **Tampering** | Malicious `.git/hooks`, `.gitmodules`, or `setup.py` `cmdclass` | Hardened `git clone` (`core.hooksPath=/dev/null`, no submodules); static scan only (target code is never imported or executed). |
| **Repudiation** | Silent background script execution or missing audit trail | Every verdict yields deterministic rule IDs, file paths, line numbers, risk breakdown, and SHA-256/timestamp metadata. |
| **Information Disclosure** | Repo symlink escaping sandbox to access local `~/.ssh` or `.env` files | Canonical path containment check blocks symlink escape; dashboard disables CORS cross-origin sharing and sets strict CSP. |
| **Denial of Service** | Massive repo / binary blob / zip bomb exhausting RAM | `--depth 1` shallow clone, 60s clone timeout, `512 KB` per-file read limit, binary extension skipping, and bounded 2,000-file cap. |
| **Elevation of Privilege** | Typosquatted `package.json` `postinstall` or reverse shell | Layer 2 + Layer 4 catch `postinstall`/`preinstall` droppers, `eval`/`exec`, `pickle`, `pty.spawn`, and C2 webhooks before install. |

---

## 5. REST API Specification (Local Dashboard `http://127.0.0.1:8765`)

| Method | Path | Purpose | Security Controls |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Serves single-page dark-mode Web Dashboard | CSP (`default-src 'self'`, inline style/script nonce or self-contained), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` |
| `GET` | `/api/health` | Engine readiness, loaded rule counts, sandbox status | Zero host secrets exposed |
| `GET` | `/api/rules` | Lists active malware & prompt-injection rules | Read-only |
| `POST` | `/api/scan` | Executes sandboxed scan (`{"target": "...", "forge_skill": true}`) | Pydantic input validation; blocks SSRF/unsafe schemes (`400`) |
| `GET` | `/api/scans` | Lists recent scan summaries (in-memory bounded cache) | No untrusted raw file bodies cached on disk |
| `GET` | `/api/scans/{scan_id}` | Retrieves full `ScanReport` JSON by ID | Validated scan ID format |
