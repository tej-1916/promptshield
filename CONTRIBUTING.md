# Contributing to PromptShield

Thank you for helping improve PromptShield. This project is early-stage, so keep
changes focused, well-tested, and easy to review.

## Environment setup

Use Python 3.12 and install the project in editable mode with development
dependencies:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
pre-commit install
```

## Branch workflow

- Start from the latest `main` branch.
- Create a descriptive feature branch for each change.
- Do not commit directly to `main`.
- Keep pull requests scoped to one issue or coherent change.
- Do not merge your own pull request without maintainer review.

## Validation commands

Before opening a pull request, run:

```bash
ruff check .
ruff format --check .
mypy src
pytest
python -m build
pip-audit
```

For CLI-facing changes, also run:

```bash
promptshield --help
promptshield version
promptshield --version
python -m promptshield --help
```

## Pull-request expectations

A pull request should include:

- A clear summary of the change.
- Tests for new or changed behavior.
- Notes about validation commands that were run.
- Any limitations, follow-up work, or intentionally deferred scope.

## No-secrets policy

Never commit credentials, API keys, tokens, private certificates, personal data,
or production configuration secrets. If a secret is accidentally committed,
notify maintainers immediately so it can be rotated and removed from history.
