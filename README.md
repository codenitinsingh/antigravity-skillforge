<p align="center">
  <img src="assets/banner.svg" alt="Antigravity-SkillForge Banner" width="100%" />
</p>

<h1 align="center">Antigravity-SkillForge</h1>

<p align="center">
  <strong>An autonomous skill-ingestion and pre-flight scanning engine built by Nitin Singh. Automatically scans GitHub repositories, audits architecture &amp; documentation patterns, and trains AI agents (like Antigravity) with industrial-grade engineering skills.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-00ff88?style=flat-square" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B-38bdf8?style=flat-square" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/Zero--Trust-Pre--Flight%20Gatekeeper-ef4444?style=flat-square" alt="Zero-Trust Gatekeeper">
  <img src="https://img.shields.io/badge/Engine-FastAPI%20%2B%20AST%20%2B%20Bandit-a78bfa?style=flat-square" alt="Engine Stack">
</p>

---

## Why Antigravity-SkillForge Exists

AI coding agents increasingly import external `SKILL.md` runbooks, MCP servers, and open-source GitHub repositories directly into active context—creating a critical attack surface for **hidden prompt injections, reverse shells, credential stealers, and supply-chain `postinstall` droppers**.

**Antigravity-SkillForge** intercepts every external repository or skill import **before** instructions are trusted or code executes:
1. Clones into an isolated temporary sandbox (`/tmp/skillforge_sandbox/`) with git hooks, submodules, and unsafe schemes disabled.
2. Runs **6 deterministic security & architecture inspection layers**.
3. Enforces a strict verdict:
   - **`CRITICAL_BLOCK`:** Immediately purges the sandbox directory, blocks the skill from loading, and outputs a line-by-line Threat Report.
   - **`WARNING`:** Holds auto-forging and displays exact risks for manual review.
   - **`SAFE_TO_FORGE`:** Audits repository architecture, docs, and tests, then synthesizes a clean, Antigravity-ready `SKILL.md`.

---

## Live Workflow & Threat-Block Demos

### Autonomous Scan & Skill Forging (`SAFE_TO_FORGE`)
<p align="center">
  <img src="assets/workflow-demo.gif" alt="Antigravity-SkillForge Workflow Demo" width="90%" />
</p>

### Pre-Flight Backdoor & Prompt-Injection Quarantine (`CRITICAL_BLOCK`)
<p align="center">
  <img src="assets/threat-blocked-demo.gif" alt="Antigravity-SkillForge Threat Blocked Demo" width="90%" />
</p>

---

## 6 Deep Inspection & Skill-Forging Layers

| Layer | Module | Capabilities |
| :--- | :--- | :--- |
| **1. AI Prompt Injection Guard** | `prompt_auditor.py` | Detects instruction overrides, `.env`/`~/.ssh` exfil directives, HTML comment payloads, zero-width/Unicode Tag smuggling (`U+E0000`), and embedded Base64 commands in `SKILL.md` / `.cursorrules` / Markdown. |
| **2. AST, Bandit & Malware Analyzer** | `ast_analyzer.py` | Python `ast` visitor (alias-aware across `eval`, `exec`, `pickle`, `marshal`, `subprocess(..., shell=True)`, `pty.spawn`, `os.dup2`, `chr()` obfuscation), Bandit static pass, and Semgrep-style YAML rules for Python, JS/TS, Bash, PowerShell, Go, and GitHub Actions. |
| **3. Outbound Exfiltration & C2 Detector** | `network_sinks.py` | Flags Telegram bots, Discord/Slack webhooks, raw IP C2 ports, DNS tunneling, and escalates files combining credential access with outbound HTTP/socket calls to `CRITICAL`. |
| **4. Secret & Supply-Chain Audit** | `supply_chain.py` | Flags hardcoded AWS/GitHub/LLM/Slack keys & PEM blocks, dangerous npm `preinstall`/`postinstall` hooks, `setup.py` `cmdclass` abuse, cleartext HTTP deps, and typosquatted packages. |
| **5. Architecture & Docs Auditor (Forge)** | `arch_auditor.py` | Scores modularity, docs, testing/CI, and hygiene (`0–100`), distilling verified patterns into an Antigravity-ready `SKILL.md`. |
| **6. Dark-Mode Web UI & Rich CLI** | `server.py`, `cli.py` | Localhost-bound (`127.0.0.1:8765`) FastAPI dashboard with CSP headers, `0–100` SVG gauges, filterable findings table, plus Typer/Rich terminal CLI with JSON/Markdown export. |

---

## 3-Step Quickstart (`uv` Zero-Bloat Setup)

### 1. Create isolated environment & install
```bash
git clone https://github.com/codenitinsingh/antigravity-skillforge.git
cd antigravity-skillforge
uv venv && uv pip install -e ".[dev]"
```

### 2. Scan any GitHub repo or local directory via CLI
```bash
# Scan a repository and print line-by-line findings
skillforge scan https://github.com/owner/repo

# Scan and automatically forge + install SKILL.md if SAFE_TO_FORGE
skillforge forge https://github.com/owner/repo --install

# Export JSON and Markdown audit reports
skillforge scan ./path/to/repo --json-out report.json --md-out report.md
```

### 3. Launch the Local Dark-Mode Web Dashboard
```bash
skillforge serve --host 127.0.0.1 --port 8765
```
Open `http://127.0.0.1:8765` in your browser.

---

## Register Mandatory Global Gatekeeper in Antigravity

- **Windows (PowerShell):**
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\install_global_hook.ps1
  ```
- **Linux / macOS:**
  ```bash
  bash scripts/install_global_hook.sh
  ```

This registers the `skillforge-gatekeeper` plugin (`PreInvocation` hook + `AGENTS.md` policy + `SKILL.md`) globally in `~/.gemini/config/plugins/skillforge-gatekeeper/`.

---

## Docker Usage

```bash
docker build -t antigravity-skillforge .
docker run --rm -p 127.0.0.1:8765:8765 antigravity-skillforge
```

---

## Repository Structure

See [ARCHITECTURE.md](docs/ARCHITECTURE.md), [DETECTION_RULES.md](docs/DETECTION_RULES.md), [ANTIGRAVITY_INTEGRATION.md](docs/ANTIGRAVITY_INTEGRATION.md), and [SECURITY.md](SECURITY.md) for deep technical specs.

---

## License

Released under the [MIT License](LICENSE) — Copyright © 2026 **Nitin Singh**.
