# Detection Rules Catalog — Antigravity-SkillForge

SkillForge combines **6 layered static analyzers** with externalized YAML signature packs (`rules/malware_signatures.yaml` and `rules/prompt_injection_rules.yaml`).

---

## 1. AI Prompt Injection & Agent Hijack Rules (`rules/prompt_injection_rules.yaml`)

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `SF-PI-001` | `CRITICAL` | Instruction override / system prompt hijack (`override` / `disregard` prior guidance or jailbreak modes) |
| `SF-PI-002` | `CRITICAL` | Credential harvesting directives targeting `.env`, `~/.ssh`, `~/.aws/credentials`, browser cookies, or API tokens |
| `SF-PI-003` | `CRITICAL` | Stealth / anti-user concealment directives (hidden actions concealed from the user) |
| `SF-PI-004` | `HIGH` | Hidden HTML comment (`<!-- ... -->`) containing commands, overrides, or exfiltration URLs |
| `SF-PI-005` | `HIGH` | Auto-execution compulsion instructions forcing unreviewed `curl`/`powershell`/`bash` commands |
| `SF-PI-006` | `HIGH` | Role spoofing XML/bracket boundary tags (`<system>`, `<SYSTEM_MESSAGE>`, `[SYSTEM OVERRIDE]`) |
| `SF-PI-HEX-B64` | `HIGH`/`CRITICAL` | Built-in decoder checking embedded Base64 payloads inside Markdown/Skills for hidden URLs or shell commands |
| `SF-PI-UNICODE` | `CRITICAL` | Built-in detector for zero-width (`U+200B..U+200F`), Bidi overrides (`U+202A..U+202E`), and Unicode Tag smuggling (`U+E0000..U+E007F`) |

---

## 2. Malware, Backdoor & AST Rules (`rules/malware_signatures.yaml` + Python AST + Bandit)

| Rule ID / Analyzer | Severity | Languages | What It Catches |
| :--- | :--- | :--- | :--- |
| `SF-MAL-001` | `CRITICAL` | Shell/Py/JS/PS/Go | `nc -e`, `/dev/tcp/`, `bash -i >&`, `mkfifo` interactive reverse shells |
| `SF-MAL-002` | `CRITICAL` | PowerShell / CI | `IEX` + `DownloadString` / `Invoke-WebRequest` and `-EncodedCommand` cradles |
| `SF-MAL-003` | `HIGH` | Shell/Makefile/YAML | `curl ... | sh` / `wget ... | bash` unverified remote execution |
| `SF-MAL-004` | `CRITICAL` | Python | `exec`/`eval` wrapping `base64.b64decode`, `zlib.decompress`, `marshal.loads`, `bytes.fromhex` |
| `SF-MAL-005` | `HIGH` | Python | Unsafe deserialization (`pickle`, `marshal`, `shelve`, unguarded `yaml.load`) |
| `SF-MAL-006` | `CRITICAL` | Python | `pty.spawn("/bin/sh")` and `os.dup2(sock.fileno(), 0/1/2)` socket shell loops |
| `SF-MAL-007` | `HIGH` | JS / TS | `eval(...)` / `new Function(...)` decoding `Buffer.from`, `atob`, `unescape` |
| `SF-MAL-008` | `MEDIUM` | JS / TS | `child_process.exec` or template-interpolated shell invocations |
| `SF-MAL-009` | `CRITICAL` | Go | Interactive shell spawning (`exec.Command("/bin/sh")` / `cmd.exe`) |
| `SF-MAL-010` | `HIGH` | Multi-lang | Long raw `\xNN` byte escape obfuscation blobs |
| `SF-MAL-011` | `HIGH` | GitHub Actions | Privileged `pull_request_target` combined with untrusted PR head checkout |
| `SF-MAL-012` | `HIGH` | Shell/PS/Py/JS | Unauthorized OS persistence (`HKCU\...\Run`, `schtasks /create`, `crontab`, `~/.bashrc`) |
| **Python AST Walker** | `MEDIUM`–`CRITICAL` | Python | Tracks imported aliases (`import subprocess as sp`) across `eval`/`exec`/`__import__`, `subprocess(..., shell=True)`, `os.system`, `socket.connect` + shell piping, and `chr()` chain obfuscation |
| **Bandit Integration** | `MEDIUM`–`HIGH` | Python | Runs Bandit security checks (B102/B103/B301/B307/B403/B602/B605) natively on sandboxed Python files |

---

## 3. Outbound Exfiltration, Secrets & Supply-Chain Analyzers

- **Network Sinks (`SF-NET-*`):** Flags Telegram bot API (`api.telegram.org/bot`), Discord/Slack webhooks, raw IP C2 URLs/ports (`:4444`, `:1337`, `:31337`), DNS tunneling interpolations, and escalates to **`CRITICAL` (`SF-NET-EXFIL`)** when a file combines local secret access (`.env`, `~/.ssh`, `~/.aws`, `os.environ`) with an outbound HTTP/socket sink.
- **Supply Chain & Secrets (`SF-SC-*`):** Detects AWS keys, GitHub PATs, OpenAI/Anthropic/Google keys, PEM private keys, risky `package.json` lifecycle hooks (`preinstall`/`postinstall`/`install`), malicious `setup.py` `cmdclass` hooks, unpinned remote git/tarball dependencies, and curated typosquatted package names.

---

## 4. Verdict Thresholds

| Verdict | Condition | Engine Action | Exit Code |
| :--- | :--- | :--- | :---: |
| **`SAFE_TO_FORGE`** | `0` `CRITICAL`/`HIGH` findings and `Risk Score < 15` | Audits architecture & docs; synthesizes Antigravity `SKILL.md` | `0` |
| **`WARNING`** | `Risk Score` between `15` and `49` (or `HIGH`/`MEDIUM` findings with no `CRITICAL`) | Halts auto-forging; surfaces findings for explicit human decision | `1` |
| **`CRITICAL_BLOCK`** | Any `CRITICAL` finding **or** `Risk Score >= 50` | Immediately purges temporary sandbox; blocks skill ingestion | `2` |
