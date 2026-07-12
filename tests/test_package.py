"""Package import tests."""

import importlib

import promptshield


def test_package_imports() -> None:
    """The package imports successfully."""
    assert importlib.import_module("promptshield") is promptshield


def test_version_is_non_empty_string() -> None:
    """The package exposes a deterministic, non-empty version string."""
    assert isinstance(promptshield.__version__, str)
    assert promptshield.__version__
