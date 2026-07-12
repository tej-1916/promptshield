"""Package import tests."""

import importlib

import aegislm


def test_package_imports() -> None:
    """The package imports successfully."""
    assert importlib.import_module("aegislm") is aegislm


def test_version_is_non_empty_string() -> None:
    """The package exposes a deterministic, non-empty version string."""
    assert isinstance(aegislm.__version__, str)
    assert aegislm.__version__
