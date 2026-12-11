# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |

## Security Design Guarantees
- **Isolated Clone Hardening:** `git clone` runs with `shell=False`, `--depth 1`, `--no-recurse-submodules`, `core.hooksPath=/dev/null`, and `protocol.file.allow=never`.
- **SSRF & Argument Injection Defense:** Only `https://github.com/<owner>/<repo>` URLs (plus validated local filesystem directories for offline scanning) are permitted. Leading `-` flags, private IP literals, and non-HTTPS schemes are rejected before spawning `git`.
- **Symlink Traversal Prevention:** Every file path read during scanning is canonicalized and verified to remain inside the sandbox root.
- **Quarantine on `CRITICAL_BLOCK`:** Untrusted sandbox directories that fail with `CRITICAL_BLOCK` are immediately wiped.
- **Zero Telemetry & Localhost-Only Dashboard:** The web UI binds strictly to `127.0.0.1:8765` by default with `Content-Security-Policy` headers and zero external telemetry.

## Reporting a Vulnerability
If you discover a scanner bypass, sandbox escape, or security flaw in **Antigravity-SkillForge**, please do **not** open a public issue with live exploit payloads.
Report responsibly via GitHub Security Advisories on `codenitinsingh/antigravity-skillforge` with:
1. Affected module/rule and reproduction steps.
2. Minimal inert proof-of-concept fixture.
3. Suggested patch or detection rule improvement.

We acknowledge valid reports within 48 hours and aim to ship fixes and regression tests promptly.
