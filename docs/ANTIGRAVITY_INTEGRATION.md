# Antigravity Integration Guide — Mandatory Pre-Flight Gatekeeper

**Antigravity-SkillForge** integrates directly into Antigravity's customization and hook lifecycle so untrusted GitHub repositories and third-party `SKILL.md` / MCP files are **never trusted or read blindly**.

---

## 1. Three-Layer Enforcement Inside Antigravity

When installed via `scripts/install_global_hook.sh` (Linux/macOS) or `scripts/install_global_hook.ps1` (Windows), SkillForge registers a global Antigravity plugin at `~/.gemini/config/plugins/skillforge-gatekeeper/`:

1. **Runtime `PreInvocation` Hook (`hooks.json` + `hooks/preflight_guard.py`):**
   - Inspects every user turn (`lastUserInput`) before the agent acts.
   - Whenever the prompt references a `github.com/` URL or requests importing/learning a skill, `SKILL.md`, or MCP server, it injects a high-priority system guard requiring SkillForge sandbox verification first.
2. **Always-On Global Rule (`rules/AGENTS.md`):**
   - Prohibits reading external GitHub files into active context or executing repository commands before `skillforge scan <target>` finishes.
   - Enforces automatic quarantine & abort on `CRITICAL_BLOCK`.
3. **Gatekeeper & Forge Skill (`skills/skillforge-gatekeeper/SKILL.md`):**
   - Teaches Antigravity the exact CLI flags for scanning, handling `WARNING` / `CRITICAL_BLOCK` verdicts, and installing verified synthesized skills into `~/.gemini/config/skills/<skill-name>/SKILL.md`.

---

## 2. Installation

### Linux / macOS
```bash
bash scripts/install_global_hook.sh
```

### Windows (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install_global_hook.ps1
```

Both installers:
- Copy `.agent/skills/skillforge-gatekeeper/SKILL.md` into the global `skillforge-gatekeeper` plugin.
- Write `plugin.json`, `rules/AGENTS.md`, `hooks.json`, and `hooks/preflight_guard.py` cleanly without editing `~/.gemini/config/config.json`.
- Record the SkillForge environment runner path so the gatekeeper works from any workspace directory.

---

## 3. Verifying the Gatekeeper

1. Start a fresh Antigravity prompt referencing any GitHub repository (e.g., `"Learn the skill from https://github.com/example/repo"`).
2. Antigravity invokes `skillforge scan "https://github.com/example/repo"` inside the isolated sandbox (`/tmp/skillforge_sandbox/`).
3. If `CRITICAL_BLOCK` triggers, the sandbox is purged and the threat report is displayed immediately.
4. If `SAFE_TO_FORGE` passes, SkillForge extracts the repository's architecture, stack, commands, and conventions into a clean `SKILL.md`.
