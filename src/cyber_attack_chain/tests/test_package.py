"""
Tests that keep the package's public surface and its packaging in step with the code:

* every name a package lists in ``__all__`` exists,
* the console script of ``pyproject.toml`` points at a real object,
* every third-party library the code imports is a dependency in ``pyproject.toml`` (and the other way
  round: a dependency nothing imports is reported, so that the list does not grow stale).

The packaging tests need the source tree (``pyproject.toml`` next to ``src/``); they are skipped when
the package runs from somewhere else, and where no TOML reader exists (Python 3.10 without ``tomli``).
"""
import ast
import importlib
import re
import sys
import unittest
from pathlib import Path

import cyber_attack_chain

PACKAGE = Path(cyber_attack_chain.__file__).resolve().parent
ROOT = PACKAGE.parents[1]  # <root>/src/cyber_attack_chain
PYPROJECT = ROOT / "pyproject.toml"

# What an import is called on PyPI, where that differs from the import name, or is not a dependency
# of its own: ``elastic_transport`` is installed by ``elasticsearch`` and imported only if present.
DISTRIBUTION = {"pydantic_settings": "pydantic-settings", "elastic_transport": "elasticsearch"}
PACKAGES = (
    "cyber_attack_chain",
    "cyber_attack_chain.clients",
    "cyber_attack_chain.config",
    "cyber_attack_chain.correlation",
    "cyber_attack_chain.db",
    "cyber_attack_chain.models",
    "cyber_attack_chain.services",
    "cyber_attack_chain.transformers",
    "cyber_attack_chain.utils",
)


def load_pyproject():
    if not PYPROJECT.is_file():
        raise unittest.SkipTest(f"{PYPROJECT} not found: not running from a source tree")
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib
        except ImportError:
            raise unittest.SkipTest("no TOML reader (Python < 3.11 without tomli)")
    with PYPROJECT.open("rb") as handle:
        return tomllib.load(handle)


def requirement_name(requirement):
    """``"elasticsearch[async]>=8.17,<9"`` -> ``"elasticsearch"``, normalised as PyPI does."""
    name = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", requirement).group(1)
    return re.sub(r"[-_.]+", "-", name).lower()


def imported_third_party(directory):
    """Top-level names the modules under ``directory`` (tests excluded) import and that are not standard library."""
    found = {}
    for path in sorted(directory.rglob("*.py")):
        if "tests" in path.relative_to(directory).parts:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module.split(".")[0]]
            else:
                continue
            for name in names:
                if name != "cyber_attack_chain" and name not in sys.stdlib_module_names:
                    found.setdefault(name, path.name)
    return found


class PublicSurface(unittest.TestCase):
    def test_every_name_a_package_exports_exists(self):
        for name in PACKAGES:
            with self.subTest(package=name):
                module = importlib.import_module(name)
                self.assertTrue(module.__doc__, "a package says what it is")
                for exported in getattr(module, "__all__", ()):
                    self.assertTrue(hasattr(module, exported), f"{name}.{exported}")

    def test_the_version_is_a_string(self):
        self.assertIsInstance(cyber_attack_chain.__version__, str)
        self.assertTrue(cyber_attack_chain.__version__)

    def test_the_settings_module_is_not_hidden_behind_the_settings_object(self):
        import cyber_attack_chain.config as config
        import cyber_attack_chain.config.settings as settings_module

        self.assertTrue(hasattr(settings_module, "Settings"))
        self.assertIs(config.settings, settings_module)


class Packaging(unittest.TestCase):
    def test_the_console_script_points_at_the_cli(self):
        scripts = load_pyproject()["project"]["scripts"]
        self.assertEqual(list(scripts), ["attack-chain"])
        module, _, attribute = scripts["attack-chain"].partition(":")
        self.assertTrue(hasattr(importlib.import_module(module), attribute), scripts["attack-chain"])

    def test_the_package_is_found_in_the_src_layout(self):
        project = load_pyproject()
        self.assertEqual(project["tool"]["setuptools"]["packages"]["find"]["where"], ["src"])
        self.assertTrue((ROOT / "src" / "cyber_attack_chain" / "__init__.py").is_file())

    def test_the_requires_python_floor_is_the_one_the_code_is_written_for(self):
        requires = load_pyproject()["project"]["requires-python"]
        self.assertRegex(requires, r"^>=3\.(10|11|12)")

    def test_every_library_the_code_imports_is_a_declared_dependency(self):
        declared = {requirement_name(r) for r in load_pyproject()["project"]["dependencies"]}
        needed = {}
        for name, where in imported_third_party(PACKAGE).items():
            needed.setdefault(DISTRIBUTION.get(name, re.sub(r"[-_.]+", "-", name).lower()), (name, where))
        missing = {dist: found for dist, found in needed.items() if dist not in declared}
        self.assertEqual(missing, {}, "imported by the code but not in [project].dependencies")

    def test_every_declared_dependency_is_used(self):
        declared = {requirement_name(r) for r in load_pyproject()["project"]["dependencies"]}
        used = {DISTRIBUTION.get(name, re.sub(r"[-_.]+", "-", name).lower()) for name in imported_third_party(PACKAGE)}
        self.assertEqual(sorted(declared - used), [], "declared but imported by nothing")

    def test_the_requirements_files_name_the_same_core_libraries(self):
        declared = {requirement_name(r) for r in load_pyproject()["project"]["dependencies"]}
        path = ROOT / "requirements.txt"
        if not path.is_file():
            self.skipTest("no requirements.txt")
        listed = {
            requirement_name(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith(("#", "-"))
        }
        self.assertEqual(declared - listed, set(), "in pyproject.toml but not in requirements.txt")


if __name__ == "__main__":
    unittest.main()
