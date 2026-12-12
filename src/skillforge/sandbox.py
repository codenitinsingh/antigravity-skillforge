"""Isolated sandbox manager for cloning/copying untrusted repositories safely."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlparse

from skillforge.models import Finding, Severity

_GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_GITHUB_URL_PATH_RE = re.compile(
    r"^/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$"
)

_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".next",
    ".svelte-kit",
    ".astro",
}

_BINARY_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".mp4",
    ".mov",
    ".mp3",
    ".wav",
    ".onnx",
    ".gguf",
    ".pt",
    ".pth",
    ".safetensors",
    ".pyc",
    ".pyo",
}


class SandboxError(Exception):
    """Base sandbox failure."""


class UnsafeTargetError(SandboxError):
    """Raised when a target URL or path violates SSRF or argument-injection constraints."""


@dataclass
class SandboxSession:
    """Active isolated directory prepared for static analysis."""

    scan_id: str
    target: str
    source_type: str
    repo_slug: str
    sandbox_dir: Path
    repo_root: Path
    is_ephemeral: bool
    purged: bool = False


def get_sandbox_root() -> Path:
    """Resolve sandbox root directory safely across POSIX and Windows."""
    env_val = os.environ.get("SKILLFORGE_SANDBOX_ROOT", "").strip()
    if env_val:
        parts = Path(env_val).parts
        # On Windows, map POSIX /tmp/<subpath> overrides cleanly into system temp directory
        if os.name == "nt" and len(parts) >= 2 and parts[0] in {"/", "\\"} and parts[1] == "tmp":
            return Path(tempfile.gettempdir()).joinpath(*parts[2:])
        return Path(env_val)

    return Path(tempfile.gettempdir()) / "skillforge_sandbox"


def _is_forbidden_host(host: str) -> bool:
    lowered = host.lower().strip("[]")
    if lowered in {"localhost", "metadata.google.internal"}:
        return True
    try:
        ip = ipaddress.ip_address(lowered)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )
    except ValueError:
        return False


def normalize_and_validate_target(target: str) -> Tuple[str, str, str]:
    """Validate target string against SSRF, scheme abuse, and git flag injection.

    Returns:
        Tuple of (source_type ['github' | 'local'], normalized_target, repo_slug)
    """
    cleaned = target.strip()
    if not cleaned or "\x00" in cleaned:
        raise UnsafeTargetError("Target cannot be empty or contain null bytes.")
    if cleaned.startswith("-"):
        raise UnsafeTargetError("Refusing target starting with '-' to prevent git argument injection.")

    # Support shorthand owner/repo (only when not an existing local relative path)
    if _GITHUB_SLUG_RE.match(cleaned) and not Path(cleaned).exists():
        slug = cleaned[:-4] if cleaned.endswith(".git") else cleaned
        return "github", f"https://github.com/{slug}.git", slug.split("/")[-1]

    if "://" in cleaned or cleaned.startswith("git@") or cleaned.startswith("ext::"):
        parsed = urlparse(cleaned)
        if parsed.scheme != "https":
            raise UnsafeTargetError(
                f"Blocked unsupported or unsafe URL scheme '{parsed.scheme or 'ssh/ext'}'. Only https://github.com is permitted."
            )
        host = (parsed.hostname or "").lower()
        if _is_forbidden_host(host) or host not in {"github.com", "www.github.com"}:
            raise UnsafeTargetError(
                f"Blocked non-GitHub or private host '{host}'. Only public https://github.com repositories are permitted."
            )
        match = _GITHUB_URL_PATH_RE.match(parsed.path)
        if not match:
            raise UnsafeTargetError(
                f"Invalid GitHub repository URL path '{parsed.path}'. Expected https://github.com/<owner>/<repo>."
            )
        owner, repo = match.group(1), match.group(2)
        if repo.endswith(".git"):
            repo = repo[:-4]
        if not repo or owner in {".", ".."} or repo in {".", ".."}:
            raise UnsafeTargetError("Path traversal segments are not allowed in repository slug.")
        return "github", f"https://github.com/{owner}/{repo}.git", repo

    local_path = Path(cleaned).expanduser().resolve()
    if not local_path.exists() or not local_path.is_dir():
        raise UnsafeTargetError(f"Local target directory does not exist: {cleaned}")
    return "local", str(local_path), local_path.name


def _handle_remove_readonly(func: Callable, path: str, exc_info: object) -> None:
    """Clear read-only attributes (common in .git objects on Windows) before deletion."""
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


class SandboxManager:
    """Creates, isolates, walks, and cleans up repository scanning sandboxes."""

    def __init__(self, sandbox_root: Optional[Path] = None, max_file_kb: int = 512, max_files: int = 2000) -> None:
        self.sandbox_root = (sandbox_root or get_sandbox_root()).resolve()
        self.max_file_bytes = max_file_kb * 1024
        self.max_files = max_files

    def prepare(self, target: str, isolate_local: bool = True) -> SandboxSession:
        """Validate target and clone/stage it inside a fresh isolated sandbox directory."""
        source_type, normalized, repo_slug = normalize_and_validate_target(target)
        scan_id = uuid.uuid4().hex[:12]

        if source_type == "github":
            sandbox_dir = self.sandbox_root / scan_id
            repo_dest = sandbox_dir / "repo"
            sandbox_dir.mkdir(parents=True, exist_ok=True)
            timeout_sec = int(os.environ.get("SKILLFORGE_CLONE_TIMEOUT", "60"))
            cmd = [
                "git",
                "clone",
                "--depth",
                "1",
                "--no-recurse-submodules",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.file.allow=never",
                "-c",
                "submodule.recurse=false",
                "--",
                normalized,
                str(repo_dest),
            ]
            try:
                proc = subprocess.run(
                    cmd,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                self._remove_dir(sandbox_dir)
                raise SandboxError(f"Git clone timed out after {timeout_sec}s for {normalized}") from exc
            except OSError as exc:
                self._remove_dir(sandbox_dir)
                raise SandboxError(f"Failed to invoke git clone: {exc}") from exc

            if proc.returncode != 0:
                self._remove_dir(sandbox_dir)
                stderr_msg = (proc.stderr or proc.stdout or "Unknown git error").strip().splitlines()[-1]
                raise SandboxError(f"Git clone failed for {normalized}: {stderr_msg}")

            return SandboxSession(
                scan_id=scan_id,
                target=normalized,
                source_type="github",
                repo_slug=repo_slug,
                sandbox_dir=sandbox_dir,
                repo_root=repo_dest,
                is_ephemeral=True,
            )

        local_root = Path(normalized)
        if not isolate_local:
            return SandboxSession(
                scan_id=scan_id,
                target=normalized,
                source_type="local",
                repo_slug=repo_slug,
                sandbox_dir=local_root,
                repo_root=local_root,
                is_ephemeral=False,
            )

        sandbox_dir = self.sandbox_root / scan_id
        repo_dest = sandbox_dir / "repo"
        sandbox_dir.mkdir(parents=True, exist_ok=True)
        self._safe_copy_local(local_root, repo_dest)
        return SandboxSession(
            scan_id=scan_id,
            target=normalized,
            source_type="local",
            repo_slug=repo_slug,
            sandbox_dir=sandbox_dir,
            repo_root=repo_dest,
            is_ephemeral=True,
        )

    def _safe_copy_local(self, src_root: Path, dst_root: Path) -> None:
        """Copy local tree safely into sandbox, skipping heavy/VCS dirs and preserving symlinks as inert."""
        dst_root.mkdir(parents=True, exist_ok=True)
        resolved_src = src_root.resolve()
        for current, dirs, files in os.walk(src_root, followlinks=False):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
            cur_path = Path(current)
            rel_dir = cur_path.relative_to(src_root)
            target_dir = dst_root / rel_dir
            target_dir.mkdir(parents=True, exist_ok=True)
            for fname in files:
                src_file = cur_path / fname
                dst_file = target_dir / fname
                if src_file.is_symlink():
                    # Copy symlink metadata only when safe; never follow outside src_root
                    try:
                        link_target = os.readlink(src_file)
                        os.symlink(link_target, dst_file)
                    except OSError:
                        pass
                    continue
                try:
                    resolved = src_file.resolve()
                    if not _is_within(resolved, resolved_src):
                        continue
                    if src_file.stat().st_size <= self.max_file_bytes * 4:
                        shutil.copy2(src_file, dst_file)
                except OSError:
                    continue

    def iter_safe_files(self, repo_root: Path) -> Tuple[List[Path], List[Finding]]:
        """Enumerate scannable text/source files while catching symlink sandbox escapes."""
        resolved_root = repo_root.resolve()
        safe_files: List[Path] = []
        findings: List[Finding] = []

        for current, dirs, files in os.walk(repo_root, followlinks=False):
            # Allow .github and .agent inspection, skip noisy cache/VCS dirs
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            cur_path = Path(current)
            for fname in sorted(files):
                fpath = cur_path / fname
                rel = fpath.relative_to(repo_root).as_posix()

                if fpath.is_symlink():
                    try:
                        target_resolved = fpath.resolve(strict=False)
                    except OSError:
                        target_resolved = fpath
                    if not _is_within(target_resolved, resolved_root):
                        findings.append(
                            Finding(
                                rule_id="SF-SBX-001",
                                title="Symlink Escape Attempt Outside Sandbox Root",
                                severity=Severity.HIGH,
                                category="sandbox_escape",
                                layer="sandbox",
                                file_path=rel,
                                line=1,
                                evidence=f"Symlink points outside sandbox -> {target_resolved}",
                                remediation="Remove symlinks targeting external host paths.",
                            )
                        )
                    continue

                if fpath.suffix.lower() in _BINARY_EXTS:
                    continue

                try:
                    resolved_file = fpath.resolve()
                    if not _is_within(resolved_file, resolved_root):
                        findings.append(
                            Finding(
                                rule_id="SF-SBX-002",
                                title="Path Canonicalization Outside Sandbox",
                                severity=Severity.HIGH,
                                category="sandbox_escape",
                                layer="sandbox",
                                file_path=rel,
                                line=1,
                                evidence=str(resolved_file),
                                remediation="Ensure all repository entries reside inside the repository tree.",
                            )
                        )
                        continue
                    if fpath.stat().st_size > self.max_file_bytes:
                        continue
                except OSError:
                    continue

                safe_files.append(fpath)
                if len(safe_files) >= self.max_files:
                    return safe_files, findings

        return safe_files, findings

    def purge(self, session: SandboxSession) -> bool:
        """Delete ephemeral sandbox directory cleanly and mark session purged."""
        if not session.is_ephemeral:
            return False
        if session.sandbox_dir.exists():
            self._remove_dir(session.sandbox_dir)
        session.purged = not session.sandbox_dir.exists()
        return session.purged

    @staticmethod
    def _remove_dir(path: Path) -> None:
        if not path.exists():
            return
        if hasattr(shutil, "rmtree"):
            try:
                shutil.rmtree(path, onerror=_handle_remove_readonly)
            except TypeError:
                shutil.rmtree(path, ignore_errors=True)


def _is_within(candidate: Path, root: Path) -> bool:
    """Python 3.9-safe path containment check."""
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False
