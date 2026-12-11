# Antigravity-SkillForge

An autonomous skill-ingestion and pre-flight scanning engine built by Nitin Singh. Automatically scans GitHub repositories, audits architecture & documentation patterns, and trains AI agents (like Antigravity) with industrial-grade engineering skills.

- **Workspace Folder:** `C:\Antigravity_Projects\06_2026-12-11_Antigravity-SkillForge`
- **Created:** 2026-12-11 (Project #06)

## Structure
- `src/` — Application source code (`src/server.py`, `src/public/`)
- `config/` — Lightweight settings & `.env.example`
- `docs/` — Lightweight GitHub Pages Cloudflare Tunnel bridge

## Run Locally & Publish Live Tunnel
```powershell
powershell -ExecutionPolicy Bypass -File "C:\Users\nick\.gemini\antigravity\scratch\devops-kit\scripts\start-tunnel.ps1" -ProjectPath "C:\Antigravity_Projects\06_2026-12-11_Antigravity-SkillForge" -Port 8080
```

## Link Heavy Media (Google Drive)
```powershell
python "C:\Users\nick\.gemini\antigravity\scratch\devops-kit\scripts\gdrive-media.py" add "<google-drive-share-url>" --name intro-video --type video --project "C:\Antigravity_Projects\06_2026-12-11_Antigravity-SkillForge"
```
