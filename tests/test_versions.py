"""Release bookkeeping stays in step: VERSION, CHANGELOG.md, FEATURES.md and every
component's own version (pyproject.toml == package __version__)."""
from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$")
COMPONENT_DIRS = sorted([ROOT / "shared" / "python" / "aalai_common", ROOT / "gateway",
                         *(p for parent in ("services", "tools") for p in (ROOT / parent).iterdir()
                           if (p / "pyproject.toml").exists())])


def _field(pyproject: Path, key: str) -> str:
    m = re.search(rf'^{key}\s*=\s*"([^"]+)"', pyproject.read_text(), re.MULTILINE)
    assert m, f"{pyproject} has no {key}"
    return m.group(1)


def _platform_version() -> str:
    return (ROOT / "VERSION").read_text().strip()


def test_version_file_is_semver():
    assert SEMVER.match(_platform_version())


def test_changelog_has_an_entry_for_the_current_version():
    assert f"## [{_platform_version()}]" in (ROOT / "CHANGELOG.md").read_text()


def test_feature_list_states_the_current_version():
    assert f"Platform version: **{_platform_version()}**" in (ROOT / "FEATURES.md").read_text()


@pytest.mark.parametrize("component", COMPONENT_DIRS, ids=lambda p: p.name)
def test_component_version_is_semver_and_matches_package(component: Path):
    pyproject = component / "pyproject.toml"
    version = _field(pyproject, "version")
    assert SEMVER.match(version)
    module = importlib.import_module(_field(pyproject, "name").replace("-", "_"))
    assert module.__version__ == version


@pytest.mark.parametrize("component", COMPONENT_DIRS, ids=lambda p: p.name)
def test_feature_list_shows_each_component_version(component: Path):
    pyproject = component / "pyproject.toml"
    name, version = _field(pyproject, "name"), _field(pyproject, "version")
    rows = [line for line in (ROOT / "FEATURES.md").read_text().splitlines()
            if line.startswith(f"| `{name}` |")]
    assert len(rows) == 1, f"FEATURES.md needs exactly one components-table row for {name}"
    assert f"| {version} |" in rows[0]
