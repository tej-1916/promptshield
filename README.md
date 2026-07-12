# PromptShield

PromptShield is an open-source security testing toolkit for LLM and RAG
applications. The project aims to help teams evaluate prompt-injection risks,
system-prompt leakage, sensitive-data exposure, unsafe tool use, RAG-specific
security issues, and security reporting workflows.

> **Early-stage warning:** PromptShield is in early development. The current
> package only contains Phase 1, Issue 1 scaffolding and is **not ready for real
> security assessments**.

## Current Issue 1 scope

This repository currently provides only the minimum production-quality package
foundation:

- Python 3.12 `src/`-layout package
- Typer-based command-line interface
- Package version metadata
- pytest test suite
- Ruff, mypy, build, pip-audit, and pre-commit development tooling
- GitHub Actions CI for linting, formatting, type checking, tests, package
  build, and dependency audit
- MIT license and repository hygiene files

The following capabilities are planned but intentionally not implemented in this
issue:

- Prompt-injection attack definitions or registries
- HTTP clients or real API communication
- Scanner, evaluator, reporting, or risk-scoring logic
- Configuration parsing, authentication, dashboard, or plugin discovery

## Development installation

Use Python 3.12. From the repository root, create and activate a virtual
environment, then install PromptShield with development dependencies:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## CLI usage

After installation, the CLI exposes the package help and deterministic version
output:

```bash
promptshield --help
promptshield version
promptshield --version
python -m promptshield --help
python -m promptshield version
```

## Validation commands

Run the same checks used by CI before opening a pull request:

```bash
ruff check .
ruff format --check .
mypy src
pytest
python -m build
pip-audit
promptshield --help
promptshield version
promptshield --version
python -m promptshield --help
```

## Status

PromptShield is not ready for production use or real security assessments. This
repository is currently a foundation for future implementation work.
