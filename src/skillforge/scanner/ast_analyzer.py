"""Layer 2: Multi-language AST, Bandit, and Semgrep-style malware signature analyzer."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple

from skillforge.models import Finding, Severity
from skillforge.scanner.rule_loader import line_number_at, load_rules, read_text_safely, snippet_at

_EXT_TO_LANG = {
    ".py": "py",
    ".pyw": "py",
    ".js": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".tsx": "ts",
    ".mjs": "mjs",
    ".cjs": "cjs",
    ".sh": "sh",
    ".bash": "bash",
    ".zsh": "sh",
    ".ps1": "ps1",
    ".psm1": "psm1",
    ".bat": "bat",
    ".cmd": "cmd",
    ".go": "go",
    ".yml": "yml",
    ".yaml": "yaml",
    ".rb": "rb",
}


def _file_language(fpath: Path) -> str:
    ext = fpath.suffix.lower()
    if ext in _EXT_TO_LANG:
        return _EXT_TO_LANG[ext]
    lower_name = fpath.name.lower()
    if lower_name == "makefile":
        return "makefile"
    if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
        return "dockerfile"
    return ""


class _PythonSecurityVisitor(ast.NodeVisitor):
    """AST visitor tracking imported aliases and dangerous code execution/shell patterns."""

    def __init__(self, rel_path: str, content: str) -> None:
        self.rel_path = rel_path
        self.content = content
        self.module_aliases: Dict[str, str] = {}
        self.symbol_aliases: Dict[str, str] = {}
        self.findings: List[Finding] = []
        self.has_socket_connect = False
        self.has_shell_exec = False
        self.socket_line = 1

    def _add(self, rule_id: str, title: str, severity: Severity, category: str, line: int, remediation: str) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=category,
                layer="ast_analyzer",
                file_path=self.rel_path,
                line=line,
                evidence=snippet_at(self.content, line),
                remediation=remediation,
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            as_name = alias.asname or alias.name.split(".")[0]
            self.module_aliases[as_name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            as_name = alias.asname or alias.name
            self.symbol_aliases[as_name] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def _resolve_call_name(self, func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return self.symbol_aliases.get(func.id, func.id)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            base = self.module_aliases.get(func.value.id, self.symbol_aliases.get(func.value.id, func.value.id))
            return f"{base}.{func.attr}"
        if isinstance(func, ast.Attribute):
            return func.attr
        return ""

    def visit_Call(self, node: ast.Call) -> None:
        fq_name = self._resolve_call_name(node.func)
        line = getattr(node, "lineno", 1)

        # Dynamic eval / exec / __import__
        if fq_name in {"eval", "exec", "__import__", "builtins.eval", "builtins.exec", "importlib.import_module"}:
            sev = Severity.CRITICAL if fq_name in {"eval", "exec", "builtins.eval", "builtins.exec"} else Severity.HIGH
            self._add(
                "SF-AST-001",
                f"Dynamic Code Evaluation via {fq_name}()",
                sev,
                "dynamic_execution",
                line,
                "Avoid eval/exec or dynamic imports on untrusted inputs.",
            )

        # Unsafe deserialization
        if fq_name in {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "marshal.load", "shelve.open"}:
            self._add(
                "SF-AST-002",
                f"Unsafe Binary Deserialization via {fq_name}()",
                Severity.CRITICAL,
                "deserialization",
                line,
                "Replace pickle/marshal deserialization with JSON or schema-validated formats.",
            )
        elif fq_name == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                for kw in node.keywords
            )
            if not has_safe:
                self._add(
                    "SF-AST-003",
                    "Unsafe yaml.load() Without SafeLoader",
                    Severity.HIGH,
                    "deserialization",
                    line,
                    "Use yaml.safe_load() instead of yaml.load().",
                )

        # Shell & PTY execution
        if fq_name in {"os.system", "os.popen", "pty.spawn", "os.dup2"}:
            self.has_shell_exec = True
            sev = Severity.CRITICAL if fq_name in {"pty.spawn", "os.dup2"} else Severity.HIGH
            self._add(
                "SF-AST-004",
                f"OS Shell / Descriptor Execution via {fq_name}()",
                sev,
                "command_execution",
                line,
                "Use subprocess.run with shell=False and explicit argument arrays.",
            )

        if fq_name.startswith("subprocess.") and fq_name.split(".")[-1] in {"run", "Popen", "call", "check_output", "check_call"}:
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true:
                self.has_shell_exec = True
                self._add(
                    "SF-AST-005",
                    f"Subprocess Invoked with shell=True ({fq_name})",
                    Severity.HIGH,
                    "command_injection",
                    line,
                    "Pass command arguments as a list with shell=False.",
                )

        if fq_name.endswith(".connect") or fq_name == "socket.create_connection":
            self.has_socket_connect = True
            self.socket_line = line

        # chr() obfuscation chains inside BinOp/JoinedStr/Call args
        if self._count_chr_calls(node) >= 6:
            self._add(
                "SF-AST-006",
                "String Obfuscation via Chained chr() Calls",
                Severity.HIGH,
                "obfuscation",
                line,
                "Replace obfuscated character-code payloads with clear literals.",
            )

        self.generic_visit(node)

    def _count_chr_calls(self, node: ast.AST) -> int:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "chr":
            return 1
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "join":
            return sum(1 for sub in ast.walk(node) if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "chr")
        return 0


def _run_bandit_pass(py_files: List[Path], repo_root: Path) -> List[Finding]:
    """Run Bandit security scanner on sandboxed Python files when enabled and available."""
    if not py_files or os.environ.get("SKILLFORGE_ENABLE_BANDIT", "1") == "0":
        return []
    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", "-ll", "-r", str(repo_root)]
    try:
        proc = subprocess.run(  # nosec B603
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []

    if not proc.stdout:
        return []
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return []

    findings: List[Finding] = []
    resolved_root = repo_root.resolve()
    for item in data.get("results", []):
        raw_file = item.get("filename", "")
        try:
            rel = Path(raw_file).resolve().relative_to(resolved_root).as_posix()
        except Exception:
            rel = Path(raw_file).name
        sev_str = str(item.get("issue_severity", "MEDIUM")).upper()
        sev = Severity(sev_str) if sev_str in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else Severity.MEDIUM
        findings.append(
            Finding(
                rule_id=f"BANDIT-{item.get('test_id', 'B000')}",
                title=f"Bandit: {item.get('issue_text', 'Security issue detected')}",
                severity=sev,
                category="bandit_static",
                layer="ast_analyzer",
                file_path=rel,
                line=int(item.get("line_number", 1) or 1),
                evidence=str(item.get("code", "")).strip().splitlines()[0][:160] if item.get("code") else "",
                remediation=f"Review Bandit {item.get('test_id', '')} recommendation ({item.get('more_info', '')}).",
            )
        )
    return findings


def scan_ast_and_malware(files: List[Path], repo_root: Path) -> List[Finding]:
    """Run Python AST visitor, Bandit, and Semgrep-style YAML malware rules across repo."""
    malware_rules = load_rules("malware_signatures.yaml")
    findings: List[Finding] = []
    seen_keys: Set[Tuple[str, str, int]] = set()
    py_files: List[Path] = []

    for fpath in files:
        lang = _file_language(fpath)
        if not lang:
            continue
        content = read_text_safely(fpath)
        if content is None:
            continue
        rel = fpath.relative_to(repo_root).as_posix()

        # 1. Deep Python AST pass
        if lang == "py":
            py_files.append(fpath)
            try:
                tree = ast.parse(content, filename=rel)
                visitor = _PythonSecurityVisitor(rel, content)
                visitor.visit(tree)
                if visitor.has_socket_connect and visitor.has_shell_exec:
                    visitor._add(
                        "SF-AST-REVSHELL",
                        "Correlated Reverse Shell Behavior (Outbound Socket + Shell/PTY Execution)",
                        Severity.CRITICAL,
                        "reverse_shell",
                        visitor.socket_line,
                        "Remove outbound socket-to-shell bridging immediately.",
                    )
                for f in visitor.findings:
                    key = (f.rule_id, f.file_path, f.line)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        findings.append(f)
            except SyntaxError:
                pass

        # 2. Multi-language Semgrep-style YAML signatures (skip rule catalog files themselves)
        if rel.startswith("rules/") and lang in {"yml", "yaml"}:
            continue
        for rule in malware_rules:
            if rule.languages and lang not in rule.languages:
                continue
            for match in rule.regex.finditer(content):
                line_no = line_number_at(content, match.start())
                key = (rule.rule_id, rel, line_no)
                if key not in seen_keys:
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            category=rule.category,
                            layer="ast_analyzer",
                            file_path=rel,
                            line=line_no,
                            evidence=snippet_at(content, line_no),
                            remediation=rule.remediation,
                        )
                    )
                break

    # 3. Bandit complementary pass
    for bf in _run_bandit_pass(py_files, repo_root):
        key = (bf.rule_id, bf.file_path, bf.line)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(bf)

    return findings
