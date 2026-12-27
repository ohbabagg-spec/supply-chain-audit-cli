#!/usr/bin/env python3
"""Zero-dependency read-only supply-chain and DevSecOps static scanner."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("critical", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("critical", "GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("critical", "Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("high", "OpenAI-style Secret Key", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
]

RISKY_INSTALL_RE = re.compile(r"(curl|wget|powershell|bash\s+-c|sh\s+-c|eval\()", re.IGNORECASE)
ACTION_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#@]+)@(main|master|latest)\b", re.MULTILINE)


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    file: str
    message: str


def iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def scan_text_secrets(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for sev, label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(
                Finding(
                    severity=sev,
                    rule="secret-exposure",
                    file=rel,
                    message=f"Potential {label} detected. Move secrets to environment variables or a secret manager.",
                )
            )
    return findings


def scan_package_json(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    scripts = data.get("scripts") or {}
    for hook in ("preinstall", "install", "postinstall"):
        cmd = str(scripts.get(hook, ""))
        if cmd and RISKY_INSTALL_RE.search(cmd):
            findings.append(
                Finding(
                    severity="high",
                    rule="npm-lifecycle-hook",
                    file=rel,
                    message=f"Script '{hook}' invokes remote fetch/shell command: {cmd[:80]}",
                )
            )
    return findings


def scan_requirements(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        if "==" not in line:
            findings.append(
                Finding(
                    severity="low",
                    rule="unpinned-python-dep",
                    file=f"{rel}:{lineno}",
                    message=f"Dependency '{line}' is not pinned with '=='.",
                )
            )
    return findings


def scan_dockerfile(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if re.search(r"^FROM\s+[^\s:]+:latest\b", text, re.MULTILINE | re.IGNORECASE):
        findings.append(
            Finding(
                severity="medium",
                rule="docker-latest-tag",
                file=rel,
                message="Base image uses mutable ':latest' tag; pin a specific version or digest.",
            )
        )
    if not re.search(r"^USER\s+(?!root\b)\S+", text, re.MULTILINE | re.IGNORECASE):
        findings.append(
            Finding(
                severity="medium",
                rule="docker-missing-user",
                file=rel,
                message="No non-root USER instruction found in Dockerfile.",
            )
        )
    if re.search(r"(curl|wget).*\|\s*(sh|bash)", text, re.IGNORECASE):
        findings.append(
            Finding(
                severity="high",
                rule="docker-pipe-shell",
                file=rel,
                message="Piping remote script directly into shell detected; verify checksums first.",
            )
        )
    return findings


def scan_workflow(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if "permissions:" not in text:
        findings.append(
            Finding(
                severity="medium",
                rule="gha-missing-permissions",
                file=rel,
                message="Workflow omits explicit least-privilege 'permissions:' block.",
            )
        )
    for match in ACTION_USES_RE.finditer(text):
        findings.append(
            Finding(
                severity="medium",
                rule="gha-floating-ref",
                file=rel,
                message=f"Action '{match.group(1)}@{match.group(2)}' uses a mutable branch/tag; pin a SHA or release.",
            )
        )
    return findings


def scan_repo(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_files(root):
        if path.stat().st_size > 1_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        name = path.name.lower()

        findings.extend(scan_text_secrets(rel, text))
        if name == "package.json":
            findings.extend(scan_package_json(rel, text))
        elif name.startswith("requirements") and name.endswith(".txt"):
            findings.extend(scan_requirements(rel, text))
        elif name == "dockerfile" or name.startswith("dockerfile."):
            findings.extend(scan_dockerfile(rel, text))
        elif ".github/workflows/" in rel and name.endswith((".yml", ".yaml")):
            findings.extend(scan_workflow(rel, text))
        elif "mcp" in name and name.endswith(".json") and "npx" in text and "-y" in text:
            findings.append(
                Finding(
                    severity="low",
                    rule="mcp-unpinned-npx",
                    file=rel,
                    message="MCP config runs 'npx -y'; consider pinning an explicit package version.",
                )
            )
    findings.sort(key=lambda f: -SEVERITY_RANK.get(f.severity, 0))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only supply-chain security auditor.")
    parser.add_argument("path", nargs="?", default=".", help="Directory to scan (default: .)")
    parser.add_argument("--json", dest="json_out", default=None, help="Optional path to write JSON report.")
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default=None,
        help="Exit non-zero if any finding meets or exceeds this severity.",
    )
    args = parser.parse_args(argv)

    root = Path(args.path).resolve()
    findings = scan_repo(root)

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8"
        )

    if not findings:
        print(f"No findings detected in {root}.")
        return 0

    for f in findings:
        print(f"[{f.severity.upper()}] {f.rule} | {f.file} — {f.message}")
    print(f"\nTotal findings: {len(findings)}")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
