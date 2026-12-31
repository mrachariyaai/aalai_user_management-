"""Services share nothing but ``aalai_common``: none imports another's package."""
from __future__ import annotations

import ast
import importlib.util
import sys
from pathlib import Path

from aalai_common.config import REPO_ROOT

SHARED = "aalai_common"


def _packages(root: Path) -> list[Path]:
    """Every service package under ``root``, and the gateway's."""
    return sorted(p for p in [*root.glob("services/*/aalai_*"), root / "gateway" / "aalai_gateway"]
                  if (p / "__init__.py").is_file())


def _imported(source: str) -> set[str]:
    """The top-level names of every absolute import, wherever in the module it is."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def _third_party(name: str) -> bool:
    spec = importlib.util.find_spec(name)
    return spec is not None and "site-packages" in (spec.origin or "")


def _allowed(name: str, own: str) -> bool:
    if name in (own, SHARED) or name in sys.stdlib_module_names:
        return True
    return not name.startswith("aalai") and _third_party(name)  # also if a service is installed, not linked


def _violations(packages: list[Path]) -> list[str]:
    return [f"{module}: imports {name}"
            for package in packages for module in sorted(package.rglob("*.py"))
            for name in sorted(_imported(module.read_text())) if not _allowed(name, package.name)]


def test_services_import_no_other_service_package():
    packages = _packages(REPO_ROOT)
    assert {p.name for p in packages} >= {"aalai_events", "aalai_audit", "aalai_identity", "aalai_authentication",
                                          "aalai_user_profile", "aalai_gateway"}
    assert _violations(packages) == []


def test_the_boundary_scan_reports_another_service_and_a_repo_module(tmp_path):
    for service in ("identity", "audit"):
        package = tmp_path / "services" / service / f"aalai_{service}"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("")
    (tmp_path / "services" / "identity" / "aalai_identity" / "api.py").write_text(
        "import os, httpx\nimport aalai_identity.repo\nfrom . import repo\nfrom aalai_common import ids\n"
        "def late():\n    from aalai_audit.chain import append\n    import probe_service\n")
    found = _violations(_packages(tmp_path))
    assert [v.split(": imports ")[1] for v in found] == ["aalai_audit", "probe_service"]
