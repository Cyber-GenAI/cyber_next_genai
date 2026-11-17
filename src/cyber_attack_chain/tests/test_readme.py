"""
Keeps ``README.md`` in step with the code: the settings it lists, the commands and options it shows, the
columns of the graph samples, the files it points to - and the loading example, which is run against a
sample the builder really produced.

A README that describes an option that no longer exists is worse than none, so these tests fail when code
and README drift apart.  Skipped where there is no README next to ``src/`` (the package is installed
instead of run from a source tree) and, for the command checks, where typer or rich is missing.
"""
import ast
import inspect
import json
import re
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

import cyber_attack_chain
from cyber_attack_chain.config.constants import Evidence
from cyber_attack_chain.config.settings import Settings
from cyber_attack_chain.tests.factories import graph_rows
from cyber_attack_chain.transformers.neo4j_to_gnn import (
    EDGE_TYPES,
    NODE_FEATURES,
    NODE_TYPES,
    SAMPLE_FORMAT,
    GraphSampleBuilder,
    edge_key,
)

PACKAGE = Path(cyber_attack_chain.__file__).resolve().parent
ROOT = PACKAGE.parents[1]
README = ROOT / "README.md"

# Variables the README mentions that are not settings of the tool: they belong to Docker Compose.
COMPOSE_ONLY = {"NEO4J_IMAGE", "NEODASH_IMAGE", "NEO4J_AUTH"}
# Flags in the README that are not options of an `attack-chain` command: those of scripts/installs_neo4j.sh.
SCRIPT_FLAGS = {"--with-dashboard"}
FLAG = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]*")


def read_readme():
    if not README.is_file():
        raise unittest.SkipTest("no README.md: not running from a source tree")
    return README.read_text(encoding="utf-8")


def section(text, start, end):
    """The part of ``text`` from the heading ``start`` up to the heading ``end``."""
    begin = text.index(start)
    return text[begin : text.index(end, begin)]


def code_blocks(text, language):
    return re.findall(rf"```{language}\n(.*?)```", text, flags=re.DOTALL)


class SettingsSection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read_readme()
        cls.table = section(cls.text, "## Configuration", "## Commands")

    def test_every_setting_is_named_in_the_configuration_section(self):
        missing = [name for name in Settings.model_fields if not re.search(rf"\b{name}\b", self.table)]
        self.assertEqual(missing, [], f"not in the README's configuration section: {missing}")

    def test_the_configuration_section_names_no_unknown_variable(self):
        named = set(re.findall(r"`([A-Z][A-Z0-9_]+)(?:=[^`]*)?`", self.table))
        unknown = sorted(named - set(Settings.model_fields) - COMPOSE_ONLY)
        self.assertEqual(unknown, [], f"in the README but not a setting (typo, or a setting that was removed?): {unknown}")

    def test_the_stated_limits_are_the_real_ones(self):
        for name in ("MAX_CHAINS", "MAX_CHAIN_SIZE"):
            with self.subTest(setting=name):
                metadata = Settings.model_fields[name].metadata
                low = next(item.ge for item in metadata if hasattr(item, "ge"))
                high = next(item.le for item in metadata if hasattr(item, "le"))
                self.assertIn(f"`{name}` ({low}-{high})", self.table)


class Files(unittest.TestCase):
    def test_every_file_the_readme_points_to_exists(self):
        text = read_readme()
        suffixes = (".sh", ".txt", ".yml", ".md", ".toml", ".json", ".example")
        named = [
            token
            for token in re.findall(r"`([^`\s]+)`", text)
            if re.fullmatch(r"[\w./-]+", token) and (token.startswith(("scripts/", "docs/", "src/", "tests/")) or token.endswith(suffixes))
        ]
        self.assertTrue(named)
        missing = sorted({token for token in named if not (ROOT / token).exists() and not (PACKAGE / token).exists()})
        self.assertEqual(missing, [], f"the README points to files that do not exist: {missing}")
        for link in re.findall(r"\]\(([^)#]+)\)", text):
            if not link.startswith(("http://", "https://")):
                self.assertTrue((ROOT / link).exists(), f"broken link: {link}")


class Commands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read_readme()
        try:
            from typer.main import get_command

            from cyber_attack_chain import cli
        except ImportError as exc:  # no typer or rich: the command line cannot run either
            raise unittest.SkipTest(f"the command line needs typer and rich ({exc})")
        cls.names = sorted(get_command(cli.app).commands)
        cls.flags = {}
        for name in cls.names:
            command = getattr(cli, name.replace("-", "_"))
            found = []
            for parameter in inspect.signature(command).parameters.values():
                info = parameter.default
                found += [flag for flag in (getattr(info, "param_decls", None) or getattr(info, "decls", None) or ()) if flag.startswith("--")]
            cls.flags[name] = found

    def test_every_command_has_a_row_in_the_commands_table(self):
        table = section(self.text, "## Commands", "## The graph in Neo4j")
        for name in self.names:
            with self.subTest(command=name):
                self.assertTrue(
                    any(line.startswith(f"| `attack-chain {name}") for line in table.splitlines()),
                    f"no row for `attack-chain {name}`",
                )

    def test_every_option_is_in_the_row_of_its_command(self):
        table = section(self.text, "## Commands", "## The graph in Neo4j")
        rows = {line.split("`")[1].split()[1]: line for line in table.splitlines() if line.startswith("| `attack-chain ")}
        for name in self.names:
            for flag in self.flags[name]:
                if flag == "--verbose":
                    continue  # "Every command accepts --verbose/-v" says it once
                with self.subTest(command=name, flag=flag):
                    self.assertIn(flag, rows[name])
        self.assertIn("--verbose/-v", table)

    def test_the_readme_shows_no_option_that_does_not_exist(self):
        real = {flag for flags in self.flags.values() for flag in flags} | SCRIPT_FLAGS
        shown = set(FLAG.findall(self.text))
        self.assertEqual(sorted(shown - real), [], "options in the README that no command has")


class GraphSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read_readme()

    def test_the_format_name_is_the_real_one(self):
        self.assertIn(f'"{SAMPLE_FORMAT}"', self.text)

    def test_the_numbers_of_node_and_edge_types(self):
        for count, noun in ((len(NODE_TYPES), "node"), (len(EDGE_TYPES), "edge")):
            with self.subTest(kind=noun):
                spelled = {8: "Eight", 11: "eleven"}.get(count, str(count))
                self.assertIn(f"{spelled} {noun} types", self.text)

    def test_the_feature_table_lists_the_real_columns_in_order(self):
        table = section(self.text, "| Node type | Feature columns |", "**What the export is not.**")
        documented = {}
        for line in table.splitlines():
            match = re.match(r"^\| `(\w+)` \| (.+) \|$", line)
            if match:
                documented[match.group(1)] = re.findall(r"`(\w+)`", match.group(2))
        self.assertEqual(set(documented), set(NODE_TYPES))
        for label in NODE_TYPES:
            with self.subTest(node_type=label):
                self.assertEqual(documented[label], list(NODE_FEATURES[label]))

    def test_the_kinds_of_evidence_are_named(self):
        for kind in Evidence.ALL:
            with self.subTest(evidence=kind):
                self.assertIn(kind, self.text)

    def test_the_example_lists_the_attributes_of_the_correlation_edges(self):
        key = edge_key(*EDGE_TYPES[1])
        self.assertIn("CORRELATED_WITH", key)
        found = re.search(rf'"{re.escape(key)}": (\[[^\]]*\])', self.text)
        self.assertIsNotNone(found, "the example of a sample does not show the attribute names of CORRELATED_WITH")
        self.assertEqual(json.loads(found.group(1)), list(Evidence.ALL))

    def test_the_python_blocks_are_valid_python(self):
        blocks = code_blocks(self.text, "python")
        self.assertTrue(blocks)
        for block in blocks:
            ast.parse(block)


class _Tensor:
    """Just enough of a tensor to see which shape the README's example gives each one."""

    def __init__(self, data):
        self.shape = self.shape_of(data)

    @staticmethod
    def shape_of(data):
        shape = []
        while isinstance(data, list):
            shape.append(len(data))
            if not data:
                break
            data = data[0]
        return tuple(shape)

    def reshape(self, *shape):
        total = 1
        for size in self.shape:
            total *= size
        rows, width = shape
        assert rows == -1 and width > 0, shape
        assert total % width == 0, (self.shape, shape)
        reshaped = _Tensor([])
        reshaped.shape = (total // width, width)
        return reshaped


class _HeteroData:
    """``data[node_type]`` and ``data[source, relationship, target]`` hand out the same store every time."""

    def __init__(self):
        self.stores = {}

    def __getitem__(self, key):
        return self.stores.setdefault(key, types.SimpleNamespace())


def one_event_rows():
    """A chain of a single event and nothing else: every other node type is empty."""
    rows = graph_rows()
    rows["events"] = rows["events"][:1]
    rows["chain"] = {**rows["chain"], "size": 1, "totalSize": 1}
    for name in ("resources", "parents", "eventTechniques", "techniques", "sequence"):
        rows[name] = []
    return rows


class LoadingExample(unittest.TestCase):
    """
    The PyTorch Geometric example of the README, run with stand-ins for ``torch`` and ``torch_geometric``.
    That checks what the example does with a sample - which keys it reads, the shapes it builds, the empty
    node types and edge types - and nothing about the real libraries, which are not installed here.
    """

    @classmethod
    def setUpClass(cls):
        text = read_readme()
        blocks = [block for block in code_blocks(text, "python") if "def to_hetero" in block]
        assert len(blocks) == 1, "expected exactly one loading example in the README"
        cls.code = blocks[0].split("with open(")[0]  # the function, not the reading of a file that is not here

    def load(self, rows):
        torch = types.ModuleType("torch")
        torch.float32, torch.long = "float32", "long"
        torch.tensor = lambda data, dtype=None: _Tensor(data)
        geometric = types.ModuleType("torch_geometric")
        data_module = types.ModuleType("torch_geometric.data")
        data_module.HeteroData = _HeteroData
        geometric.data = data_module
        modules = {"torch": torch, "torch_geometric": geometric, "torch_geometric.data": data_module}
        sample = GraphSampleBuilder.build(rows)
        namespace = {}
        with mock.patch.dict(sys.modules, modules):
            exec(compile(self.code, "README.md", "exec"), namespace)
            return sample, namespace["to_hetero"](sample)

    def check(self, rows):
        sample, data = self.load(rows)
        for label in NODE_TYPES:
            with self.subTest(node_type=label):
                expected = (len(sample["nodes"][label]["ids"]), len(sample["nodeFeatureNames"][label]))
                self.assertEqual(data.stores[label].x.shape, expected)
        for kind in EDGE_TYPES:
            key = edge_key(*kind)
            with self.subTest(edge_type=key):
                table = sample["edges"][key]
                store = data.stores[kind]
                self.assertEqual(store.edge_index.shape, (2, len(table["source"])))
                if "attributes" in table:
                    self.assertEqual(store.edge_attr.shape, (len(table["source"]), len(sample["edgeAttributeNames"][key])))
                else:
                    self.assertFalse(hasattr(store, "edge_attr"))
        return sample

    def test_a_chain_with_everything(self):
        sample = self.check(graph_rows())
        self.assertGreater(len(sample["edges"][edge_key(*EDGE_TYPES[1])]["source"]), 0)  # it has CORRELATED_WITH edges

    def test_a_chain_of_one_event_has_empty_types_that_still_load(self):
        sample = self.check(one_event_rows())
        self.assertEqual(sample["nodes"]["Host"]["ids"], [])
        self.assertEqual(sample["edges"][edge_key(*EDGE_TYPES[1])]["source"], [])


if __name__ == "__main__":
    unittest.main()
