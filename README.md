# Supply Chain Audit CLI

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Security: Read-Only](https://img.shields.io/badge/mode-read--only%20scanner-success)](#what-it-checks)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-blue)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A fast, **zero-dependency, read-only static security scanner** for modern repositories. Inspects dependencies, Dockerfiles, GitHub Actions workflows, MCP configs, and source files for common supply-chain and secret-exposure risks — before CI or production.

---

## What It Checks

| Category | Examples Flagged |
| --- | --- |
| **Leaked Secrets** | Hardcoded OpenAI/Anthropic/AWS/GitHub token patterns and private key headers |
| **Risky `package.json` Scripts** | `postinstall` / `preinstall` shell hooks using `curl`, `wget`, `bash`, or `eval` |
| **Unpinned Python Deps** | `requirements.txt` entries without version pins (`==`) |
| **Dockerfile Hardening** | Running as `root` (missing `USER`), floating `:latest` base tags, `curl \| sh` |
| **GitHub Actions CI** | Broad/missing permissions, floating action refs (`@main` / `@master`) |
| **MCP Config Hygiene** | Unpinned `npx -y` commands and inline hardcoded API tokens |

---

## Quickstart

```bash
# Scan the current repository
python audit.py .

# Fail CI (exit code 1) on high-severity findings and export JSON
python audit.py /path/to/repo --fail-on high --json report.json
```

## Disclaimer

This scanner performs heuristic static checks to surface common hygiene risks quickly. It complements — and does not replace — full SCA tools, secret managers, or dedicated security reviews.

## License

Released under the [MIT License](LICENSE).
