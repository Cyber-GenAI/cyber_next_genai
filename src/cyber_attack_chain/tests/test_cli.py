"""
Tests for ``cli.py``.

The commands are tested through their ``_run_*`` functions (the typer functions only forward
their options to them - ``Wrappers`` checks that), with the pipeline running over fakes and the
console writing into a buffer.  Pure helpers (what is shown, how untrusted text is made safe) are
tested directly.  The tests are plain ``TestCase``s: ``_run_*`` start their own event loop.
"""
import contextlib
import io
import json
import logging
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

for _name, _value in (
    ("ELASTIC_HOST", "https://es.test:9200"),
    ("ELASTIC_USER", "test"),
    ("ELASTIC_PASSWORD", "test"),
    ("NEO4J_PASSWORD", "test"),
):
    os.environ.setdefault(_name, _value)

import typer  # noqa: E402
from neo4j.exceptions import ClientError, TransientError  # noqa: E402
from rich.console import Console  # noqa: E402

from cyber_attack_chain import cli  # noqa: E402
from cyber_attack_chain.clients.elastic_client import ChainStorageError  # noqa: E402
from cyber_attack_chain.clients.neo4j_client import Neo4jClient  # noqa: E402
from cyber_attack_chain.config.settings import ConfigurationError, Settings, reset_settings  # noqa: E402
from cyber_attack_chain.db.schema import Neo4jSchemaManager  # noqa: E402
from cyber_attack_chain.services.attack_chain_service import (  # noqa: E402
    AsyncDataManager,
    ChainOutcome,
    PipelineResult,
    SchemaSetupError,
)
from cyber_attack_chain.services.export_service import MAX_EXPORT, ExportResult  # noqa: E402
from cyber_attack_chain.services.graph_service import MAX_LIMIT  # noqa: E402
from cyber_attack_chain.tests.factories import (  # noqa: E402
    GRAPH_HEADER,
    buckets_of,
    chain_id,
    graph_event,
    graph_rows,
    scenario,
    three_chains,
)
from cyber_attack_chain.tests.fakes import (  # noqa: E402
    FakeElastic,
    FakeNeo4j,
    RecordingSleep,
    schema_rows,
    serve_chain_graphs,
)
from cyber_attack_chain.transformers.neo4j_to_gnn import SAMPLE_FORMAT  # noqa: E402

ENV = {
    "ELASTIC_HOST": "https://es.test:9200",
    "ELASTIC_USER": "elastic",
    "ELASTIC_PASSWORD": "es-secret-pw",
    "NEO4J_PASSWORD": "neo-secret-pw",
    "NEO4J_URI": "bolt://neo.test:7687",
}
SECRETS = ("es-secret-pw", "neo-secret-pw")
ESC = "\x1b"

PROCESS = dict(
    time_gte=None, time_lte=None, min_risk=None, max_chains=None, max_chain_size=None,
    dry_run=False, no_elasticsearch=False, no_neo4j=False, as_json=False, verbose=False,
)
SHOW = dict(chain_id=None, min_size=3, as_json=False, verbose=False)
LIST = dict(limit=20, min_size=1, min_risk=0, as_json=False, verbose=False)
EXPORT = dict(out=None, limit=1000, min_size=2, min_risk=0, overwrite=False, as_json=False, verbose=False)
CHECK = dict(time_gte=None, time_lte=None, min_risk=None, as_json=False, verbose=False)


def recording_console(buffer):
    return Console(file=buffer, width=240, color_system=None, force_terminal=False, highlight=False)


def render_markup(text):
    """What a console shows for ``text`` (markup consumed, escapes resolved)."""
    buffer = io.StringIO()
    recording_console(buffer).print(text)
    return buffer.getvalue()


def ttp(technique_id, name, tactic_id):
    return {"id": technique_id, "name": name, "isSubtechnique": False, "tacticIds": [tactic_id]}


def full_chain():
    """
    A three-event chain in the shape ``GraphQueryService.get_chain`` returns.  The events carry
    their ``ttps`` (what Neo4j answers) and the ``technique`` / ``tactic`` the service derives
    from them, so the same dictionary serves as the rows of a fake Neo4j and as the finished chain.
    """
    chain = dict(GRAPH_HEADER)
    chain["events"] = [
        graph_event(0, ruleName="Phishing attachment", severity="medium", technique="Phishing", tactic="Initial Access",
                    ttps=[ttp("T1566", "Phishing", "TA0001")]),
        graph_event(1, ruleName="PowerShell encoded", severity="high", processName="powershell.exe",
                    technique="Command and Scripting Interpreter", tactic="Execution",
                    ttps=[ttp("T1059", "Command and Scripting Interpreter", "TA0002")]),
        graph_event(2, ruleName="SMB lateral", severity="critical", hostname="h2"),
    ]
    chain["links"] = [
        {"source": "ev-0", "target": "ev-1", "reason": "lineage", "strength": "strong"},
        {"source": "ev-1", "target": "ev-2", "reason": "lateral", "strength": "strong"},
    ]
    chain["techniques"] = [{"id": "T1059", "name": "Command and Scripting Interpreter", "isSubtechnique": False, "tacticIds": ["TA0002"]}]
    return chain


# ================================================================== pure helpers
class PrintableText(unittest.TestCase):
    def test_none_is_a_dash(self):
        self.assertEqual(cli.printable(None), "-")

    def test_terminal_escape_sequences_are_defused(self):
        text = cli.printable(f"evil {ESC}[2J{ESC}]0;pwned\x07 end")
        self.assertNotIn(ESC, text)
        self.assertNotIn("\x07", text)
        self.assertTrue(text.startswith("evil ") and text.endswith(" end"))

    def test_c1_controls_are_defused(self):
        self.assertEqual(cli.printable("a\x9b31mb"), "a?31mb")

    def test_line_breaks_and_tabs_become_spaces(self):
        self.assertEqual(cli.printable("a\r\nb\tc"), "a  b c")

    def test_bidirectional_overrides_vanish(self):
        self.assertEqual(cli.printable("abc\u202edef\u2066"), "abcdef")

    def test_a_lone_surrogate_cannot_break_the_output(self):
        text = cli.printable("a\ud800b")
        self.assertEqual(text, "a?b")
        text.encode("utf-8")

    def test_a_limit_cuts_with_an_ellipsis(self):
        self.assertEqual(cli.printable("abcdef", 4), "abc…")
        self.assertEqual(cli.printable("abcd", 4), "abcd")
        self.assertEqual(cli.printable("abcdef", 1), "…")
        self.assertEqual(cli.printable("abcdef"), "abcdef")

    def test_other_values_are_converted(self):
        self.assertEqual(cli.printable(42), "42")
        self.assertEqual(cli.printable(["x"]), "['x']")

    def test_ordinary_unicode_is_kept(self):
        self.assertEqual(cli.printable("سلام ✓ → ü"), "سلام ✓ → ü")


class Cell(unittest.TestCase):
    def test_markup_in_data_is_shown_literally(self):
        evil = "[bold red]boom[/bold red] [link=http://evil.example]click[/link]"
        self.assertIn(evil, render_markup(cli.cell(evil)))

    def test_without_the_escape_the_same_text_would_be_read_as_markup(self):
        evil = "[bold red]boom[/bold red]"
        self.assertNotIn(evil, render_markup(evil))  # why cell() exists

    def test_plain_text_is_unchanged(self):
        self.assertEqual(cli.cell("plain text"), "plain text")

    def test_a_trailing_backslash_cannot_swallow_the_next_tag(self):
        self.assertIn("path\\", render_markup(cli.cell("path\\") + "[green]ok[/green]"))

    def test_control_characters_are_removed_too(self):
        self.assertNotIn(ESC, cli.cell(f"{ESC}[31mred"))


class ShortTime(unittest.TestCase):
    def test_an_iso_time_is_shortened(self):
        self.assertEqual(cli.short_time("2026-10-01T10:03:00.123Z"), "2026-10-01 10:03:00")

    def test_no_time_is_a_dash(self):
        self.assertEqual((cli.short_time(None), cli.short_time("")), ("-", "-"))

    def test_hostile_text_is_defused(self):
        self.assertNotIn(ESC, cli.short_time(f"{ESC}[2J2026"))


class Options(unittest.TestCase):
    def test_nothing_is_fine(self):
        self.assertEqual(cli.validate_run_options(), [])

    def test_valid_values_are_fine(self):
        self.assertEqual(cli.validate_run_options("now-24h", "now", 0, 1, 1), [])
        self.assertEqual(cli.validate_run_options("now-1y/d", "2026-10-01T00:00:00Z", 100, 500, 1000), [])

    def test_each_bad_value_is_named_by_its_flag(self):
        cases = (
            (dict(time_gte="yesterday"), "--from"),
            (dict(time_lte="soon"), "--to"),
            (dict(min_risk=101), "--min-risk"),
            (dict(min_risk=-1), "--min-risk"),
            (dict(max_chains=0), "--max-chains"),
            (dict(max_chains=501), "--max-chains"),
            (dict(max_chain_size=0), "--max-chain-size"),
            (dict(max_chain_size=1001), "--max-chain-size"),
        )
        for kwargs, flag in cases:
            with self.subTest(kwargs=kwargs):
                problems = cli.validate_run_options(**kwargs)
                self.assertEqual(len(problems), 1)
                self.assertIn(flag, problems[0])

    def test_all_problems_are_reported_at_once(self):
        problems = cli.validate_run_options("x", "y", 500, 0, 0)
        self.assertEqual(len(problems), 5)

    def test_a_blank_bound_is_a_problem_not_the_default(self):
        self.assertEqual(len(cli.validate_window("", None)), 1)
        self.assertEqual(len(cli.validate_window(None, "  ")), 1)

    def test_a_reversed_absolute_window_is_a_problem(self):
        (problem,) = cli.validate_window("2026-10-02T00:00:00Z", "2026-10-01T00:00:00Z")
        self.assertIn("earlier", problem)
        self.assertEqual(len(cli.validate_window("2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z")), 1)
        self.assertEqual(cli.validate_window("2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z"), [])

    def test_date_math_cannot_be_compared_and_is_not(self):
        self.assertEqual(cli.validate_window("now", "now-1d"), [])
        self.assertEqual(cli.validate_window("2026-01-01||+1M/d", "2026-01-01"), [])

    def test_the_value_that_is_echoed_is_made_safe_and_short(self):
        (problem,) = cli.validate_window(f"{ESC}[31m", None)
        self.assertNotIn(ESC, problem)
        (problem,) = cli.validate_window("x" * 5000, None)
        self.assertLess(len(problem), 250)

    def test_the_limits_are_those_of_the_settings(self):
        def bound(field, kind):
            return next(getattr(meta, kind) for meta in Settings.model_fields[field].metadata if hasattr(meta, kind))

        self.assertEqual(bound("MAX_CHAINS", "le"), cli.MAX_CHAINS_LIMIT)
        self.assertEqual(bound("MAX_CHAIN_SIZE", "le"), cli.MAX_CHAIN_SIZE_LIMIT)
        self.assertEqual(bound("MIN_RISK_SCORE", "le"), 100)
        self.assertEqual(bound("MAX_CHAINS", "ge"), 1)
        self.assertEqual(bound("MAX_CHAIN_SIZE", "ge"), 1)


class RunReport(unittest.TestCase):
    @staticmethod
    def result(*outcomes, **fields):
        return PipelineResult(outcomes=list(outcomes), chains_found=len(outcomes), **fields)

    def test_headlines(self):
        ok = ChainOutcome("a", elasticsearch_id="a", neo4j_stored=True)
        bad = ChainOutcome("b", errors={"neo4j": "x"})
        self.assertEqual(cli.run_headline(self.result(ok, ok)), ("2 attack chain(s) processed", "green"))
        self.assertEqual(cli.run_headline(self.result()), ("No attack chains found in the window", "yellow"))
        self.assertEqual(cli.run_headline(self.result(ok, dry_run=True)), ("Dry run: 1 chain(s) would be stored", "cyan"))
        self.assertEqual(cli.run_headline(self.result(ok, bad, ok)), ("1 of 3 chain(s) failed", "red"))

    def test_the_summary_of_a_real_run(self):
        ok = ChainOutcome("a", elasticsearch_id="a", neo4j_stored=True, statements=9)
        lines = cli.run_summary(self.result(ok, alerts_scanned=120, duration_seconds=2.34), "attack-chains-*")
        self.assertEqual(
            lines,
            ["Alerts scanned: 120", "Chains found: 1", "Stored in Elasticsearch (attack-chains-*): 1", "Stored in Neo4j: 1", "Duration: 2.3s"],
        )

    def test_the_summary_of_a_dry_run_counts_statements_not_stores(self):
        outcomes = [ChainOutcome("a", statements=9), ChainOutcome("b", statements=11)]
        lines = cli.run_summary(self.result(*outcomes, dry_run=True), "t")
        self.assertIn("Cypher statements that would run: 20", lines)
        self.assertFalse([line for line in lines if line.startswith("Stored")])

    def test_failures_are_listed_per_stage(self):
        bad = ChainOutcome("chain-b", errors={"elasticsearch": "refused", "neo4j": "down"})
        rows, hidden = cli.failure_rows(self.result(ChainOutcome("a"), bad))
        self.assertEqual(rows, [("chain-b", "elasticsearch", "refused"), ("chain-b", "neo4j", "down")])
        self.assertEqual(hidden, 0)
        self.assertIn("Failed: 1", cli.run_summary(self.result(bad), "t"))

    def test_a_long_list_of_failures_is_cut_and_counted(self):
        outcomes = [ChainOutcome(f"c{i}", errors={"neo4j": "x"}) for i in range(25)]
        rows, hidden = cli.failure_rows(self.result(*outcomes))
        self.assertEqual((len(rows), hidden), (cli.MAX_FAILURE_ROWS, 5))
        rows, hidden = cli.failure_rows(self.result(*outcomes), limit=100)
        self.assertEqual((len(rows), hidden), (25, 0))


class ChainView(unittest.TestCase):
    def test_the_header(self):
        lines = cli.chain_header_lines(full_chain())
        self.assertEqual(lines[0], "Chain: chain-abc")
        self.assertIn("Events: 3", lines)
        self.assertIn("Time range: 2026-10-01 10:00:00 → 2026-10-01 10:04:00", lines)
        self.assertIn("Hosts: h1", lines)
        self.assertIn("Users: alice", lines)
        self.assertIn("Tactics: Initial Access, Execution", lines)
        self.assertIn("Max risk score: 73", lines)
        self.assertIn("Evidence: lateral: 1, lineage: 1", lines)

    def test_a_truncated_chain_says_so(self):
        chain = dict(full_chain(), truncated=True, totalSize=10)
        self.assertIn("Events: 3 of 10 (truncated)", cli.chain_header_lines(chain))
        self.assertIn("Events: 3 (truncated)", cli.chain_header_lines(dict(chain, totalSize=3)))

    def test_a_chain_linked_by_weak_evidence_only_is_flagged(self):
        lines = cli.chain_header_lines(dict(full_chain(), weakOnly=True))
        self.assertTrue(any("weak evidence only" in line for line in lines))
        self.assertFalse(any("weak evidence only" in line for line in cli.chain_header_lines(full_chain())))

    def test_a_chain_without_links_has_no_evidence(self):
        self.assertIn("Evidence: none", cli.chain_header_lines(dict(full_chain(), links=[])))

    def test_the_evidence_is_counted_per_kind_and_listed_in_a_fixed_order(self):
        links = [{"reason": "lineage"}] * 3 + [{"reason": "host_session"}] * 2 + [{"reason": "lateral"}, "junk", None]
        self.assertEqual(cli.evidence_summary(links), "-: 2, host_session: 2, lateral: 1, lineage: 3")
        self.assertEqual(cli.evidence_summary(None), "none")

    def test_the_event_rows(self):
        rows = cli.chain_event_rows(full_chain())
        self.assertEqual(rows[0], ("1", "2026-10-01 10:00:00", "Phishing attachment", "medium", "h1", "cmd.exe", "Initial Access → Phishing"))
        self.assertEqual(rows[1][5], "powershell.exe")
        self.assertEqual(rows[2][3:5], ("critical", "h2"))
        self.assertEqual(rows[2][6], "-")  # no technique known

    def test_missing_fields_do_not_break_the_rows(self):
        bare = {"events": [{"position": 0}, {"timestamp": None, "ruleName": None, "severity": None, "hostname": None,
                                              "processName": None, "technique": "Only technique", "tactic": None}]}
        rows = cli.chain_event_rows(bare)
        self.assertEqual(rows[0], ("1", "-", "-", "-", "-", "-", "-"))
        self.assertEqual(rows[1][6], "Only technique")

    def test_hostile_text_is_defused(self):
        evil = {"events": [graph_event(0, ruleName=f"{ESC}[2Jrule", hostname="h\x07ost", processName="cmd\r\n.exe", technique=f"{ESC}]0;x\x07")]}
        for value in cli.chain_event_rows(evil)[0]:
            self.assertNotIn(ESC, value)
            self.assertNotIn("\x07", value)
            self.assertNotIn("\n", value)

    def test_long_text_is_cut(self):
        row = cli.chain_event_rows({"events": [graph_event(0, ruleName="r" * 200, processName="p" * 200, hostname="h" * 200)]})[0]
        self.assertEqual((len(row[2]), len(row[4]), len(row[5])), (40, 24, 30))

    def test_technique_rows(self):
        self.assertEqual(
            cli.technique_rows(full_chain()),
            [("T1059", "Command and Scripting Interpreter", "Execution")],
        )
        self.assertEqual(cli.technique_rows({"techniques": [{"id": "T1", "name": None, "tacticIds": None}]}), [("T1", "T1", "-")])

    def test_severity_markup(self):
        self.assertEqual(cli.severity_markup("critical"), "[bold red]CRITICAL[/bold red]")
        self.assertEqual(cli.severity_markup("low"), "[green]LOW[/green]")
        self.assertEqual(cli.severity_markup(" High "), "[red]HIGH[/red]")
        self.assertEqual(cli.severity_markup("weird"), "weird")

    def test_an_unknown_severity_is_shown_literally_never_interpreted(self):
        for hostile in ("[x]", "[blink]x", "[link=http://evil.example]y[/link]", "\\[red]", "[/]"):
            with self.subTest(severity=hostile):
                self.assertIn(hostile, render_markup(cli.severity_markup(hostile)))

    def test_the_list_rows(self):
        rows = cli.chain_list_rows([GRAPH_HEADER, dict(GRAPH_HEADER, chainId="chain-2", truncated=True, weakOnly=True, hosts=["a", "b"])])
        self.assertEqual(
            rows[0],
            ("chain-abc", "3", "73", "2026-10-01 10:00:00", "2026-10-01 10:04:00", "h1", "Initial Access, Execution", "-"),
        )
        self.assertEqual((rows[1][0], rows[1][5], rows[1][7]), ("chain-2", "a, b", "TW"))


# ============================================================== commands over fakes
class CliCase(unittest.TestCase):
    """The pipeline over fakes, the console in a buffer, a known environment."""

    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        patcher = mock.patch.dict(os.environ, ENV, clear=True)
        patcher.start()
        reset_settings()
        self.addCleanup(patcher.stop)
        self.addCleanup(reset_settings)  # runs first: the next test must not see this test's settings

        self.out, self.err = io.StringIO(), io.StringIO()
        self.use(cli, "console", recording_console(self.out))
        self.use(cli, "err_console", recording_console(self.err))
        self.logging = mock.Mock()
        self.use(cli, "configure_logging", self.logging)
        self.use(cli, "_robust_streams", mock.Mock())  # would reconfigure the real test streams

        self.neo = FakeNeo4j()
        self.healthy_schema()
        self.es = FakeElastic(buckets_of(scenario()))
        self.use(cli, "AsyncDataManager", self.new_manager)

    def use(self, target, name, value):
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def healthy_schema(self):
        indexes, constraints = schema_rows()
        self.neo.respond("SHOW INDEXES", indexes)
        self.neo.respond("SHOW CONSTRAINTS", constraints)

    def new_manager(self):
        client = Neo4jClient(self.neo, database=None, write_retries=0, sleep=RecordingSleep())
        return AsyncDataManager(es_client=self.es, neo4j_client=client)

    def serve_chain(self, chain):
        self.neo.respond("MATCH (c:AttackChain {id: $chainId}) RETURN", [{k: v for k, v in chain.items() if k not in ("events", "links", "techniques")}])
        self.neo.respond("collect(DISTINCT", chain["events"])
        self.neo.respond("CORRELATED_WITH", chain["links"])
        self.neo.respond("RETURN t.id AS id", chain["techniques"])
        self.neo.respond("ORDER BY c.lastTimestamp DESC", [{k: v for k, v in chain.items() if k not in ("events", "links", "techniques")}])

    def run_with_json(self, function, **kwargs):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = function(**kwargs)
        return code, stdout.getvalue()

    def assertNoControlCharacters(self, text):
        for ch in text:
            if ch != "\n":
                self.assertFalse(ord(ch) < 32 or 127 <= ord(ch) < 160, f"control character {ch!r} in the output")


class Process(CliCase):
    def run_process(self, **kwargs):
        return cli._run_process(**{**PROCESS, **kwargs})

    def test_a_run_reports_what_it_did_and_exits_zero(self):
        self.assertEqual(self.run_process(), cli.EXIT_OK)
        out = self.out.getvalue()
        self.assertIn("1 attack chain(s) processed", out)
        self.assertIn("Stored in Elasticsearch (attack-chains-*): 1", out)
        self.assertIn("Stored in Neo4j: 1", out)
        self.assertEqual(self.err.getvalue(), "")
        self.assertEqual(len(self.es.stored), 1)

    def test_the_options_reach_the_pipeline(self):
        self.run_process(time_gte="now-1h", time_lte="now", min_risk=30, max_chains=5, max_chain_size=7)
        self.assertEqual(
            self.es.fetches, [dict(time_gte="now-1h", time_lte="now", min_risk_score=30, max_chains=5, max_chain_size=7)]
        )

    def test_whitespace_around_a_bound_is_dropped(self):
        self.assertEqual(self.run_process(time_gte=" now-2h ", time_lte="now\n"), cli.EXIT_OK)
        self.assertEqual((self.es.fetches[0]["time_gte"], self.es.fetches[0]["time_lte"]), ("now-2h", "now"))

    def test_bad_options_exit_two_before_anything_happens(self):
        code = self.run_process(time_gte="yesterday", min_risk=500)
        self.assertEqual(code, cli.EXIT_USAGE)
        err = self.err.getvalue()
        self.assertIn("--from", err)
        self.assertIn("--min-risk", err)
        self.assertEqual((self.es.fetches, self.neo.statements), ([], []))

    def test_both_stores_switched_off_leave_nothing_to_do(self):
        self.assertEqual(self.run_process(no_elasticsearch=True, no_neo4j=True), cli.EXIT_USAGE)
        self.assertIn("nothing to do", self.err.getvalue())
        self.assertEqual(self.es.fetches, [])

    def test_both_stores_switched_off_is_fine_for_a_dry_run(self):
        self.assertEqual(self.run_process(no_elasticsearch=True, no_neo4j=True, dry_run=True), cli.EXIT_OK)

    def test_one_store_can_be_left_out(self):
        self.assertEqual(self.run_process(no_neo4j=True), cli.EXIT_OK)
        self.assertEqual(self.neo.statements, [])
        self.assertEqual(len(self.es.stored), 1)

    def test_a_dry_run_writes_nothing_and_says_so(self):
        self.assertEqual(self.run_process(dry_run=True), cli.EXIT_OK)
        out = self.out.getvalue()
        self.assertIn("Dry run: 1 chain(s) would be stored", out)
        self.assertIn("Nothing was written", out)
        self.assertEqual((self.es.stored, self.neo.statements), ([], []))

    def test_a_chain_that_failed_makes_the_exit_code_one_and_is_listed(self):
        self.es.buckets = three_chains()
        ids = [chain_id(bucket) for bucket in self.es.buckets]
        self.es.store_errors[ids[1]] = ChainStorageError("mapper_parsing_exception")
        self.assertEqual(self.run_process(), cli.EXIT_FAILED)
        out = self.out.getvalue()
        self.assertIn("1 of 3 chain(s) failed", out)
        self.assertIn("Failed: 1", out)
        self.assertIn(ids[1], out)
        self.assertIn("mapper_parsing_exception", out)

    def test_hostile_error_text_cannot_inject_markup_or_escape_sequences(self):
        evil = f"[bold red]pwned[/bold red] {ESC}[2J"
        self.es.store_errors[chain_id(self.es.buckets[0])] = ChainStorageError(evil)
        self.assertEqual(self.run_process(), cli.EXIT_FAILED)
        self.assertIn("[bold red]pwned[/bold red]", self.out.getvalue())
        self.assertNoControlCharacters(self.out.getvalue())

    def test_a_warning_is_shown(self):
        self.es.scan = {"scanned": 50000, "truncated": True}
        self.assertEqual(self.run_process(), cli.EXIT_OK)
        self.assertIn("safety cap", self.out.getvalue())

    def test_a_quiet_window_is_a_hint_not_an_error(self):
        self.es.buckets = []
        self.assertEqual(self.run_process(), cli.EXIT_OK)
        out = self.out.getvalue()
        self.assertIn("No attack chains found in the window", out)
        self.assertIn("wider window", out)

    def test_json_output_is_only_json(self):
        code, stdout = self.run_with_json(cli._run_process, **{**PROCESS, "as_json": True})
        self.assertEqual(code, cli.EXIT_OK)
        report = json.loads(stdout)
        self.assertEqual((report["ok"], report["chainsFound"], report["neo4jStored"]), (True, 1, 1))
        self.assertEqual(self.out.getvalue(), "")  # nothing but the JSON went to stdout

    def test_json_output_of_a_failed_run_still_exits_one(self):
        self.es.store_errors[chain_id(self.es.buckets[0])] = ChainStorageError("refused")
        code, stdout = self.run_with_json(cli._run_process, **{**PROCESS, "as_json": True})
        self.assertEqual(code, cli.EXIT_FAILED)
        self.assertFalse(json.loads(stdout)["ok"])

    def test_a_configuration_problem_exits_two_and_names_it(self):
        with mock.patch.dict(os.environ, {"NEO4J_PASSWORD": "x"}, clear=True):
            reset_settings()
            code = self.run_process()
        self.assertEqual(code, cli.EXIT_USAGE)
        err = self.err.getvalue()
        self.assertIn("ELASTIC_HOST", err)
        self.assertNotIn("Traceback", err)

    def test_a_schema_that_cannot_be_prepared_exits_one(self):
        self.neo = FakeNeo4j()
        self.neo.fail_statement("CREATE CONSTRAINT", ClientError("permission denied"))
        self.assertEqual(self.run_process(), cli.EXIT_FAILED)
        self.assertIn("permission denied", self.err.getvalue())
        self.assertEqual(self.es.fetches, [])

    def test_an_unexpected_error_is_one_line_not_a_traceback(self):
        self.es.fetch_error = RuntimeError("search failed")
        self.assertEqual(self.run_process(), cli.EXIT_FAILED)
        err = self.err.getvalue()
        self.assertIn("RuntimeError: search failed", err)
        self.assertNotIn("Traceback", err)

    def test_an_interrupt_exits_130(self):
        self.es.fetch_error = KeyboardInterrupt()
        self.assertEqual(self.run_process(), cli.EXIT_INTERRUPTED)
        self.assertIn("interrupted", self.err.getvalue())

    def test_logging_follows_the_settings_and_the_verbose_flag(self):
        self.run_process()
        self.logging.assert_called_with("INFO", None, verbose=False)
        self.run_process(verbose=True)
        self.logging.assert_called_with("INFO", None, verbose=True)

    def test_logging_still_starts_when_the_configuration_is_broken(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            reset_settings()
            self.assertEqual(self.run_process(), cli.EXIT_USAGE)
        self.logging.assert_called_with("INFO", None, verbose=False)


class Show(CliCase):
    def run_show(self, **kwargs):
        return cli._run_show(**{**SHOW, **kwargs})

    def test_the_newest_chain_is_shown(self):
        self.serve_chain(full_chain())
        self.assertEqual(self.run_show(), cli.EXIT_OK)
        out = self.out.getvalue()
        for expected in ("chain-abc", "Phishing attachment", "PowerShell encoded", "SMB lateral", "CRITICAL",
                         "Initial Access → Phishing", "Evidence: lateral: 1, lineage: 1", "T1059"):
            self.assertIn(expected, out)
        self.assertEqual(self.neo.statements[0][1]["minSize"], 3)

    def test_the_minimum_size_is_passed_on(self):
        self.serve_chain(full_chain())
        self.run_show(min_size=5)
        self.assertEqual(self.neo.statements[0][1]["minSize"], 5)

    def test_a_chain_can_be_asked_for_by_id(self):
        self.serve_chain(full_chain())
        self.assertEqual(self.run_show(chain_id="  chain-abc "), cli.EXIT_OK)
        self.assertEqual(self.neo.statements[0][1], {"chainId": "chain-abc"})

    def test_an_unknown_chain_id_exits_one(self):
        self.assertEqual(self.run_show(chain_id="chain-nope"), cli.EXIT_FAILED)
        self.assertIn("chain-nope", self.err.getvalue())

    def test_no_chains_at_all_is_a_hint_and_exit_zero(self):
        self.assertEqual(self.run_show(), cli.EXIT_OK)
        out = self.out.getvalue()
        self.assertIn("No attack chains found", out)
        self.assertIn("attack-chain process", out)

    def test_json_is_the_chain(self):
        self.serve_chain(full_chain())
        code, stdout = self.run_with_json(cli._run_show, **{**SHOW, "as_json": True})
        self.assertEqual(code, cli.EXIT_OK)
        self.assertEqual(json.loads(stdout)["chainId"], "chain-abc")
        self.assertEqual(len(json.loads(stdout)["events"]), 3)
        self.assertEqual(self.out.getvalue(), "")

    def test_json_for_an_unknown_chain_is_empty_and_exits_one(self):
        code, stdout = self.run_with_json(cli._run_show, **{**SHOW, "as_json": True, "chain_id": "chain-nope"})
        self.assertEqual((code, json.loads(stdout)), (cli.EXIT_FAILED, {}))

    def test_hostile_event_fields_cannot_inject_markup_or_escape_sequences(self):
        chain = full_chain()
        chain["events"][0].update(
            ruleName=f"[bold red]pwn[/bold red]{ESC}[2J", hostname="h\x07ost", processName=f"cmd{ESC}]0;title\x07.exe",
            severity="[blink]x", ttps=[ttp("T9", "[link=x]t[/link]", "TA0001")],
        )
        self.serve_chain(chain)
        self.assertEqual(self.run_show(), cli.EXIT_OK)
        out = self.out.getvalue()
        self.assertIn("[bold red]pwn[/bold red]", out)
        self.assertIn("[link=x]t[/link]", out)
        self.assertIn("[blink]x", out)
        self.assertNoControlCharacters(out)

    def test_an_empty_chain_id_is_a_usage_error(self):
        self.assertEqual(self.run_show(chain_id="   "), cli.EXIT_USAGE)
        self.assertEqual(self.neo.statements, [])

    def test_a_bad_minimum_size_is_a_usage_error(self):
        self.assertEqual(self.run_show(min_size=0), cli.EXIT_USAGE)

    def test_the_neodash_link_is_shown_only_when_configured(self):
        self.serve_chain(full_chain())
        self.run_show()
        self.assertNotIn("Interactive visualization", self.out.getvalue())
        with mock.patch.dict(os.environ, {"NEODASH_URL": "https://dash.example.com:5005"}):
            reset_settings()
            self.out.truncate(0)
            self.out.seek(0)
            self.run_show()
        self.assertIn("Interactive visualization: https://dash.example.com:5005", self.out.getvalue())


class ListChains(CliCase):
    def run_list(self, **kwargs):
        return cli._run_list(**{**LIST, **kwargs})

    def test_the_chains_are_listed(self):
        self.neo.respond("ORDER BY c.lastTimestamp DESC", [GRAPH_HEADER])
        self.assertEqual(self.run_list(), cli.EXIT_OK)
        out = self.out.getvalue()
        for expected in ("chain-abc", "h1", "Initial Access, Execution", "73", "Flags:"):
            self.assertIn(expected, out)

    def test_the_options_become_query_parameters(self):
        self.run_list(limit=5, min_size=2, min_risk=40)
        self.assertEqual(self.neo.statements[0][1], {"limit": 5, "minSize": 2, "minRisk": 40, "skip": 0})

    def test_an_empty_graph_is_said_so(self):
        self.assertEqual(self.run_list(), cli.EXIT_OK)
        self.assertIn("No attack chains found", self.out.getvalue())

    def test_bad_options_are_usage_errors_and_ask_nothing(self):
        for kwargs in (dict(limit=0), dict(limit=MAX_LIMIT + 1), dict(min_size=0), dict(min_risk=101), dict(min_risk=-1)):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.run_list(**kwargs), cli.EXIT_USAGE)
        self.assertEqual(self.neo.statements, [])

    def test_json(self):
        self.neo.respond("ORDER BY c.lastTimestamp DESC", [GRAPH_HEADER])
        code, stdout = self.run_with_json(cli._run_list, **{**LIST, "as_json": True})
        self.assertEqual((code, json.loads(stdout)[0]["chainId"]), (cli.EXIT_OK, "chain-abc"))

    def test_hostile_values_are_defused(self):
        self.neo.respond("ORDER BY c.lastTimestamp DESC", [dict(GRAPH_HEADER, hosts=[f"[red]h{ESC}[2J"], chainId="chain-[x]\x07")])
        self.run_list()
        self.assertNoControlCharacters(self.out.getvalue())
        self.assertIn("[red]h", self.out.getvalue())


def three_graphs():
    """Three chains, newest first, as ``serve_chain_graphs`` takes them."""
    return {name: graph_rows(name) for name in ("chain-new", "chain-mid", "chain-old")}


class ExportCommand(CliCase):
    """``export-graphs``: the chains of a fake Neo4j written to a file in a temporary directory."""

    def setUp(self):
        super().setUp()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.target = self.dir / "graphs.jsonl"
        self.serve(three_graphs())

    def serve(self, graphs):
        """Make the fake Neo4j hold exactly ``graphs`` (chain id -> rows), replacing what it held."""
        schema_markers = ("SHOW INDEXES", "SHOW CONSTRAINTS")
        self.neo.responses[:] = [(marker, rows) for marker, rows in self.neo.responses if marker in schema_markers]
        serve_chain_graphs(self.neo, graphs)

    def run_export(self, **kwargs):
        return cli._run_export(**{**EXPORT, "out": str(self.target), **kwargs})

    def run_export_json(self, **kwargs):
        return self.run_with_json(cli._run_export, **{**EXPORT, "out": str(self.target), "as_json": True, **kwargs})

    def lines(self, path=None):
        return (path or self.target).read_text(encoding="utf-8").splitlines()

    def leftovers(self):
        """Files in the directory other than the target: a temporary file left behind would show up here."""
        return sorted(p.name for p in self.dir.iterdir() if p != self.target)

    # ---- the file
    def test_every_chain_is_written_as_one_line(self):
        self.assertEqual(self.run_export(), cli.EXIT_OK)
        samples = [json.loads(line) for line in self.lines()]
        self.assertEqual([s["chainId"] for s in samples], ["chain-new", "chain-mid", "chain-old"])
        self.assertTrue(all(s["format"] == SAMPLE_FORMAT for s in samples))
        self.assertEqual(self.leftovers(), [])

    def test_the_export_only_reads_and_never_touches_elasticsearch(self):
        self.run_export()
        self.assertTrue(self.neo.transactions)
        self.assertEqual({t.kind for t in self.neo.transactions}, {"read"})
        self.assertEqual((self.es.fetches, self.es.stored), ([], []))

    def test_the_file_is_compact_ascii_json_lines(self):
        self.run_export()
        text = self.target.read_bytes().decode("ascii")  # raises for anything but ASCII
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\r", text)
        self.assertNotIn(", ", self.lines()[0])  # compact separators
        for token in ("NaN", "Infinity"):
            self.assertNotIn(token, text)

    def test_the_summary_says_what_was_written_and_where(self):
        self.assertEqual(self.run_export(), cli.EXIT_OK)
        out = self.out.getvalue()
        for expected in ("3 chain(s) exported", "Chains listed: 3", "Exported: 3", str(self.target), SAMPLE_FORMAT):
            self.assertIn(expected, out)
        self.assertEqual(self.err.getvalue(), "")

    def test_the_options_become_query_parameters(self):
        self.run_export(limit=7, min_size=3, min_risk=40)
        listing = [params for query, params in self.neo.statements if "ORDER BY c.lastTimestamp DESC" in query]
        self.assertEqual(listing, [{"limit": 7, "minSize": 3, "minRisk": 40, "skip": 0}])

    def test_the_limit_caps_the_number_of_chains(self):
        self.assertEqual(self.run_export(limit=2), cli.EXIT_OK)
        self.assertEqual([json.loads(line)["chainId"] for line in self.lines()], ["chain-new", "chain-mid"])

    def test_the_parent_directories_are_created(self):
        self.target = self.dir / "a" / "b" / "graphs.jsonl"
        self.assertEqual(self.run_export(), cli.EXIT_OK)
        self.assertEqual(len(self.lines()), 3)

    def test_a_home_directory_in_the_path_is_expanded(self):
        with mock.patch.dict(os.environ, {"HOME": str(self.dir), "USERPROFILE": str(self.dir)}):
            self.assertEqual(self.run_export(out="~/home-graphs.jsonl"), cli.EXIT_OK)
        self.assertEqual(len(self.lines(self.dir / "home-graphs.jsonl")), 3)

    def test_whitespace_around_the_path_is_dropped(self):
        self.assertEqual(self.run_export(out=f"  {self.target}\n"), cli.EXIT_OK)
        self.assertTrue(self.target.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX file permissions")
    def test_the_file_is_private_to_its_owner(self):
        self.run_export()
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)

    # ---- json
    def test_json_is_the_summary_and_nothing_else(self):
        code, stdout = self.run_export_json()
        self.assertEqual(code, cli.EXIT_OK)
        summary = json.loads(stdout)
        self.assertEqual(
            summary,
            {"ok": True, "chainsListed": 3, "exported": 3, "failed": [], "stoppedEarly": False,
             "format": SAMPLE_FORMAT, "file": str(self.target)},
        )
        self.assertEqual(self.out.getvalue(), "")
        self.assertTrue(stdout.isascii())

    # ---- nothing to export
    def test_no_matching_chain_writes_no_file_and_says_so(self):
        self.serve({})
        self.assertEqual(self.run_export(), cli.EXIT_OK)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])
        out = self.out.getvalue()
        self.assertIn("No attack chains matched", out)
        self.assertIn("Nothing was written", out)
        self.assertIn("attack-chain process", out)
        self.assertNotIn("File:", out)  # there is no file to point to

    def test_json_for_nothing_has_no_file(self):
        self.serve({})
        code, stdout = self.run_export_json()
        summary = json.loads(stdout)
        self.assertEqual((code, summary["exported"], summary["file"]), (cli.EXIT_OK, 0, None))

    # ---- an existing file
    def test_an_existing_file_is_kept_unless_overwrite_is_given(self):
        self.target.write_text("precious\n", encoding="utf-8")
        self.assertEqual(self.run_export(), cli.EXIT_USAGE)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "precious\n")
        self.assertIn("--overwrite", self.err.getvalue())
        self.assertEqual(self.neo.statements, [])
        self.assertEqual(self.leftovers(), [])

    def test_overwrite_replaces_the_file(self):
        self.target.write_text("previous run\n", encoding="utf-8")
        self.assertEqual(self.run_export(overwrite=True), cli.EXIT_OK)
        self.assertEqual(len(self.lines()), 3)
        self.assertNotIn("previous run", self.target.read_text(encoding="utf-8"))
        self.assertEqual(self.leftovers(), [])

    def test_overwrite_with_nothing_to_export_keeps_the_old_file(self):
        self.target.write_text("old\n", encoding="utf-8")
        self.serve({})
        self.assertEqual(self.run_export(overwrite=True), cli.EXIT_OK)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "old\n")
        self.assertEqual(self.leftovers(), [])

    # ---- chains that cannot be exported
    def test_a_chain_that_cannot_be_exported_is_listed_and_the_rest_written(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("Neo.ClientError.Statement.SyntaxError: boom"), once=True)
        self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertEqual([json.loads(line)["chainId"] for line in self.lines()], ["chain-mid", "chain-old"])
        out = self.out.getvalue()
        self.assertIn("1 of 3 chain(s) could not be exported", out)
        self.assertIn("Chains not exported", out)
        self.assertIn("chain-new", out)
        self.assertIn("The file holds the 2 chain(s) that could be exported", out)
        self.assertEqual(self.leftovers(), [])

    def test_json_lists_the_failed_chains(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("Neo.ClientError.Statement.SyntaxError: boom"), once=True)
        code, stdout = self.run_export_json()
        summary = json.loads(stdout)
        self.assertEqual((code, summary["ok"], summary["exported"]), (cli.EXIT_FAILED, False, 2))
        self.assertEqual([f["chainId"] for f in summary["failed"]], ["chain-new"])
        self.assertIn("ClientError", summary["failed"][0]["error"])

    def test_nothing_exportable_at_all_writes_no_file(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("boom"))
        self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])
        out = self.out.getvalue()
        self.assertIn("3 of 3 chain(s) could not be exported", out)
        self.assertIn("Nothing was written.", out)
        self.assertNotIn("The file holds", out)
        self.assertNotIn("File:", out)

    def test_an_export_that_stops_early_says_so(self):
        many = {f"chain-{n:02d}": graph_rows(f"chain-{n:02d}") for n in range(12)}
        self.serve(many)
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("boom"))
        self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertFalse(self.target.exists())
        self.assertIn("Stopped early", self.out.getvalue())

    def test_a_long_list_of_failures_is_cut_to_a_table_that_says_how_many_more(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("boom"))
        with mock.patch.object(cli, "MAX_FAILURE_ROWS", 2):
            self.run_export()
        out = self.out.getvalue()
        self.assertIn("... and 1 more (--json lists them all)", out)
        self.assertEqual(sum(chain in out for chain in ("chain-new", "chain-mid", "chain-old")), 2)

    def test_json_lists_every_failure_even_when_the_table_would_cut_them(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("boom"))
        with mock.patch.object(cli, "MAX_FAILURE_ROWS", 1):
            code, stdout = self.run_export_json()
        self.assertEqual(len(json.loads(stdout)["failed"]), 3)

    def test_hostile_chain_ids_and_errors_are_defused(self):
        hostile_id = f"chain-[red]\x07{ESC}[2J"
        self.serve({hostile_id: graph_rows(hostile_id), "chain-fine": graph_rows("chain-fine")})
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError(f"[bold red]x[/bold red]{ESC}[2J"), once=True)
        self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        out = self.out.getvalue()
        self.assertNoControlCharacters(out)
        self.assertIn("[bold red]x[/bold red]", out)
        self.assertIn("chain-[red]", out)
        self.assertEqual(len(self.lines()), 1)  # the other chain is still written

    def test_ids_with_control_characters_are_escaped_in_the_file(self):
        hostile_id = f"chain-\x07{ESC}[2J\u202e"
        self.serve({hostile_id: graph_rows(hostile_id)})
        self.assertEqual(self.run_export(min_size=1), cli.EXIT_OK)
        raw = self.target.read_bytes().decode("ascii")  # pure ASCII: nothing for a terminal or a viewer to act on
        self.assertNotIn(ESC, raw)
        self.assertEqual(json.loads(raw)["chainId"], hostile_id)

    # ---- the database or the disk fails
    def test_an_unreachable_database_leaves_no_file(self):
        self.neo.fail_statement("ORDER BY c.lastTimestamp DESC", TransientError("Neo.TransientError.General.DatabaseUnavailable: down"))
        self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertIn("Error:", self.err.getvalue())
        self.assertEqual(self.out.getvalue(), "")

    def test_a_database_that_dies_after_some_chains_leaves_no_partial_file(self):
        graphs = three_graphs()
        calls, written = [], []

        def die_after_the_first_chain(query, params):
            calls.append(params["chainId"])
            if len(calls) > 1:
                raise TransientError("Neo.TransientError.General.DatabaseUnavailable: down")
            return [dict(row) for row in graphs[params["chainId"]]["events"]]

        self.neo.responses.insert(0, ("RETURN e.id AS id, m.position", die_after_the_first_chain))
        write = cli._AtomicFile.write

        def spy(file, text):
            written.append(text)
            write(file, text)

        with mock.patch.object(cli._AtomicFile, "write", spy):
            self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertEqual(len(written), 1)  # the first chain was written before the database went away ...
        self.assertFalse(self.target.exists())  # ... and the half-finished file did not become the result
        self.assertEqual(self.leftovers(), [])
        self.assertIn("Error:", self.err.getvalue())

    def test_a_disk_that_fills_up_leaves_nothing(self):
        def full(self_, text):
            raise OSError(28, "No space left on device")

        with mock.patch.object(cli._AtomicFile, "write", full):
            self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertIn("No space left on device", self.err.getvalue())

    def test_a_failure_while_replacing_leaves_the_old_file_and_no_temporary(self):
        self.target.write_text("old\n", encoding="utf-8")
        with mock.patch.object(cli.os, "replace", side_effect=PermissionError(13, "Permission denied")):
            self.assertEqual(self.run_export(overwrite=True), cli.EXIT_FAILED)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "old\n")
        self.assertEqual(self.leftovers(), [])

    def test_ctrl_c_leaves_nothing_and_exits_130(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", KeyboardInterrupt())
        self.assertEqual(self.run_export(), cli.EXIT_INTERRUPTED)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertIn("interrupted", self.err.getvalue())

    def test_a_sample_that_is_not_valid_json_stops_the_export_instead_of_being_written(self):
        with mock.patch(
            "cyber_attack_chain.transformers.neo4j_to_gnn.GraphSampleBuilder.build",
            return_value={"chainId": "chain-new", "value": float("nan")},
        ):
            self.assertEqual(self.run_export(), cli.EXIT_FAILED)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])
        self.assertIn("ValueError", self.err.getvalue())

    # ---- bad options
    def test_bad_options_are_usage_errors_and_touch_nothing(self):
        for kwargs in (
            dict(out=None), dict(out=""), dict(out="   "), dict(out="a\0b"),
            dict(limit=0), dict(limit=MAX_EXPORT + 1), dict(min_size=0), dict(min_risk=101), dict(min_risk=-1),
            dict(out=str(self.dir)),
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(cli._run_export(**{**EXPORT, "out": str(self.target), **kwargs}), cli.EXIT_USAGE)
        self.assertEqual(self.neo.statements, [])
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])

    def test_every_problem_is_named_by_its_flag(self):
        self.assertEqual(self.run_export(out=None, limit=0, min_size=0, min_risk=101), cli.EXIT_USAGE)
        err = self.err.getvalue()
        for flag in ("--out", "--limit", "--min-size", "--min-risk"):
            self.assertIn(flag, err)

    def test_a_directory_is_not_a_file(self):
        self.assertEqual(self.run_export(out=str(self.dir)), cli.EXIT_USAGE)
        self.assertIn("is a directory", self.err.getvalue())

    def test_a_home_directory_that_does_not_exist_is_a_usage_error(self):
        with mock.patch.object(Path, "expanduser", side_effect=RuntimeError("Could not determine home directory.")):
            self.assertEqual(self.run_export(out="~nobody-at-all/x.jsonl"), cli.EXIT_USAGE)
        self.assertIn("home directory", self.err.getvalue())

    def test_a_path_that_cannot_be_inspected_is_a_usage_error(self):
        with mock.patch.object(Path, "is_dir", side_effect=OSError(36, "File name too long")):
            self.assertEqual(self.run_export(), cli.EXIT_USAGE)
        self.assertIn("File name too long", self.err.getvalue())
        self.assertEqual(self.neo.statements, [])

    @unittest.skipUnless(os.name == "posix", "file names with control characters")
    def test_a_hostile_path_is_defused_in_every_message_that_shows_it(self):
        hostile = self.dir / f"[red]{ESC}[2J\x07"
        hostile.mkdir()
        self.assertEqual(self.run_export(out=str(hostile)), cli.EXIT_USAGE)  # a directory
        hostile_file = self.dir / f"[red]{ESC}[2J\x07.jsonl"
        hostile_file.write_text("old\n", encoding="utf-8")
        self.assertEqual(self.run_export(out=str(hostile_file)), cli.EXIT_USAGE)  # exists
        self.assertEqual(self.run_export(out=str(hostile_file), overwrite=True), cli.EXIT_OK)  # the summary's File line
        shown = self.err.getvalue() + self.out.getvalue()
        self.assertNoControlCharacters(shown)
        self.assertIn("[red]", shown)

    # ---- the rest of the command
    def test_logging_is_configured_and_verbose_is_passed_on(self):
        self.run_export(verbose=True)
        self.logging.assert_called_with("INFO", None, verbose=True)

    def test_a_broken_configuration_is_a_usage_error(self):
        def broken():
            raise ConfigurationError("NEO4J_PASSWORD: Field required")

        self.use(cli, "AsyncDataManager", broken)
        self.assertEqual(self.run_export(), cli.EXIT_USAGE)
        self.assertIn("NEO4J_PASSWORD", self.err.getvalue())
        self.assertFalse(self.target.exists())
        self.assertEqual(self.leftovers(), [])

    def test_no_secret_reaches_the_output_or_the_file(self):
        self.neo.fail_statement("RETURN e.id AS id, m.position", ClientError("a chain failed"), once=True)
        self.run_export()
        self.run_export_json(overwrite=True)
        shown = self.out.getvalue() + self.err.getvalue() + self.target.read_text(encoding="utf-8")
        for secret in SECRETS:
            self.assertNotIn(secret, shown)


class FullDisk:
    """A file handle whose ``close`` fails after closing, as when the last buffered bytes do not fit on the disk."""

    def __init__(self, real):
        self.real = real

    def write(self, text):
        return self.real.write(text)

    def close(self):
        self.real.close()
        raise OSError(28, "No space left on device")


class AtomicFile(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.target = self.dir / "out.jsonl"

    def names(self):
        return sorted(p.name for p in self.dir.iterdir())

    def test_the_file_appears_only_on_commit_and_is_complete_when_it_does(self):
        with cli._AtomicFile(self.target) as file:
            file.write("one\n")
            self.assertFalse(self.target.exists())
            file.write("two\n")
            file.commit()
            # complete at once: the buffered text was flushed before the file took its name
            self.assertEqual(self.target.read_text(encoding="utf-8"), "one\ntwo\n")
        self.assertEqual(self.target.read_text(encoding="utf-8"), "one\ntwo\n")
        self.assertEqual(self.names(), ["out.jsonl"])

    def test_leaving_without_a_commit_removes_everything(self):
        with cli._AtomicFile(self.target) as file:
            file.write("lost\n")
        self.assertEqual(self.names(), [])

    def test_an_exception_removes_the_temporary_file_and_propagates(self):
        with self.assertRaises(RuntimeError):
            with cli._AtomicFile(self.target) as file:
                file.write("lost\n")
                raise RuntimeError("boom")
        self.assertEqual(self.names(), [])

    def test_an_earlier_file_is_replaced_only_on_commit(self):
        self.target.write_text("old\n", encoding="utf-8")
        with cli._AtomicFile(self.target) as file:
            file.write("new\n")
            self.assertEqual(self.target.read_text(encoding="utf-8"), "old\n")
        self.assertEqual(self.target.read_text(encoding="utf-8"), "old\n")
        with cli._AtomicFile(self.target) as file:
            file.write("new\n")
            file.commit()
        self.assertEqual(self.target.read_text(encoding="utf-8"), "new\n")

    def test_after_a_commit_the_temporary_name_is_left_alone(self):
        with cli._AtomicFile(self.target) as file:
            (temporary,) = list(self.dir.iterdir())
            file.commit()
            temporary.write_text("not ours", encoding="utf-8")  # whatever turns up there now is somebody else's
        self.assertEqual(temporary.read_text(encoding="utf-8"), "not ours")

    def test_text_is_written_as_utf_8_with_unix_line_ends(self):
        with cli._AtomicFile(self.target) as file:
            file.write("héllo 日本\n")
            file.commit()
        self.assertEqual(self.target.read_bytes(), "héllo 日本\n".encode("utf-8"))

    def test_the_temporary_file_is_a_hidden_neighbour_of_the_target(self):
        with cli._AtomicFile(self.target) as file:
            file.write("x")
            names = self.names()
            file.commit()
        self.assertEqual(len(names), 1)
        self.assertTrue(names[0].startswith(".out.jsonl."))
        self.assertTrue(names[0].endswith(".tmp"))

    @unittest.skipUnless(os.name == "posix", "POSIX file permissions")
    def test_the_temporary_file_is_private(self):
        with cli._AtomicFile(self.target) as file:
            (temporary,) = [p for p in self.dir.iterdir()]
            self.assertEqual(stat.S_IMODE(temporary.stat().st_mode), 0o600)
            file.commit()

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs symbolic links")
    def test_a_symbolic_link_planted_at_the_temporary_name_is_not_followed(self):
        victim = self.dir / "victim.txt"
        victim.write_text("keep me\n", encoding="utf-8")
        temporary = self.target.with_name(f".{self.target.name}.{os.getpid()}.tmp")
        temporary.symlink_to(victim)
        with self.assertRaises(FileExistsError):
            with cli._AtomicFile(self.target):
                pass
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep me\n")
        self.assertTrue(temporary.is_symlink())  # not ours: left alone

    def test_a_failing_commit_leaves_no_temporary_and_the_old_file(self):
        self.target.write_text("old\n", encoding="utf-8")
        with mock.patch.object(cli.os, "replace", side_effect=PermissionError(13, "denied")):
            with self.assertRaises(PermissionError):
                with cli._AtomicFile(self.target) as file:
                    file.write("new\n")
                    file.commit()
        self.assertEqual(self.names(), ["out.jsonl"])
        self.assertEqual(self.target.read_text(encoding="utf-8"), "old\n")

    def test_a_close_that_fails_does_not_hide_the_original_error(self):
        with self.assertRaises(RuntimeError):
            with cli._AtomicFile(self.target) as file:
                file._handle = FullDisk(file._handle)
                raise RuntimeError("the real problem")
        self.assertEqual(self.names(), [])

    def test_a_close_that_fails_on_commit_is_an_error_and_leaves_nothing(self):
        with self.assertRaises(OSError):
            with cli._AtomicFile(self.target) as file:
                file.write("x\n")
                file._handle = FullDisk(file._handle)
                file.commit()
        self.assertEqual(self.names(), [])


class ExportHeadline(unittest.TestCase):
    def test_what_each_outcome_is_called(self):
        failure = {"chainId": "c", "error": "x"}
        self.assertEqual(cli.export_headline(ExportResult(chains_listed=3, exported=3)), ("3 chain(s) exported", "green"))
        self.assertEqual(cli.export_headline(ExportResult()), ("No attack chains matched", "yellow"))
        self.assertEqual(
            cli.export_headline(ExportResult(chains_listed=3, exported=2, failures=[failure])),
            ("1 of 3 chain(s) could not be exported", "red"),
        )
        text, style = cli.export_headline(ExportResult(chains_listed=10, failures=[failure] * 10, stopped_early=True))
        self.assertEqual(style, "red")
        self.assertIn("Stopped early", text)
        self.assertIn("10 failed", text)


class Config(CliCase):
    def values(self):
        return " ".join(" ".join(row) for row in cli.config_rows())

    def test_no_secret_is_shown(self):
        self.assertEqual(cli._run_config(), cli.EXIT_OK)
        shown = self.out.getvalue() + self.err.getvalue() + self.values()
        for secret in SECRETS:
            self.assertNotIn(secret, shown)

    def test_the_neo4j_uri_is_shown(self):
        self.assertIn("bolt://neo.test:7687", self.values())

    def test_a_uri_with_a_password_is_refused_and_the_password_is_not_shown(self):
        with mock.patch.dict(os.environ, {"NEO4J_URI": "bolt://neo-user:uri-secret@neo.test:7687"}):
            reset_settings()
            self.assertEqual(cli._run_config(), cli.EXIT_USAGE)
        shown = self.out.getvalue() + self.err.getvalue()
        self.assertIn("NEO4J_URI", shown)
        self.assertNotIn("uri-secret", shown)
        self.assertEqual(self.out.getvalue(), "")

    def test_what_is_configured_is_shown(self):
        cli._run_config()
        out = self.out.getvalue()
        for expected in ("https://es.test:9200", "/elastic", "attack-chains-*", "neo.test", "now-24h", "Verify certificates"):
            self.assertIn(expected, out)

    def test_an_api_key_is_named_but_never_shown(self):
        env = {**ENV, "ELASTIC_API_KEY": "api-key-secret"}
        del env["ELASTIC_USER"], env["ELASTIC_PASSWORD"]
        with mock.patch.dict(os.environ, env, clear=True):
            reset_settings()
            values = self.values()
        self.assertIn("API key (hidden)", values)
        self.assertNotIn("api-key-secret", values)

    def test_switched_off_certificate_verification_is_called_out(self):
        with mock.patch.dict(os.environ, {"ELASTIC_VERIFY_CERTS": "false"}):
            reset_settings()
            self.assertIn("NO (development only)", self.values())

    def test_a_broken_configuration_is_reported_with_exit_two(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            reset_settings()
            self.assertEqual(cli._run_config(), cli.EXIT_USAGE)
        self.assertIn("ELASTIC_HOST", self.err.getvalue())
        self.assertEqual(self.out.getvalue(), "")


class SchemaCommand(CliCase):
    def run_schema(self, action="status", target="neo4j", verbose=False):
        return cli._run_schema(action=action, target=target, verbose=verbose)

    def empty_database(self):
        self.neo = FakeNeo4j()

    def creates(self, kind):
        return [q for q, _ in self.neo.statements if q.startswith(f"CREATE {kind}")]

    def test_the_status_of_a_healthy_schema_exits_zero(self):
        self.assertEqual(self.run_schema(), cli.EXIT_OK)
        out = self.out.getvalue()
        self.assertIn("Neo4j schema is healthy", out)
        self.assertIn(f"Constraints: {len(Neo4jSchemaManager.CONSTRAINTS)}/{len(Neo4jSchemaManager.CONSTRAINTS)}", out)

    def test_the_status_of_an_incomplete_schema_exits_one_and_says_what_is_missing(self):
        self.empty_database()
        self.assertEqual(self.run_schema(), cli.EXIT_FAILED)
        out = self.out.getvalue()
        self.assertIn("incomplete", out)
        self.assertIn("Missing constraints: constraint_logevent_id_unique", out)
        self.assertEqual(self.creates("CONSTRAINT"), [])  # status never changes anything

    def test_verbose_lists_the_indexes_and_constraints(self):
        self.run_schema(verbose=True)
        out = self.out.getvalue()
        self.assertIn("idx_logevent_timestamp", out)
        self.assertIn("constraint_host_id_unique", out)

    def test_a_schema_that_cannot_be_read_exits_one(self):
        self.neo.fail_statement("SHOW INDEXES", ClientError("not authorized"))
        self.assertEqual(self.run_schema(), cli.EXIT_FAILED)
        self.assertIn("Neo4j schema check failed", self.err.getvalue())

    def test_init_creates_what_is_missing(self):
        self.empty_database()
        self.assertEqual(self.run_schema("init"), cli.EXIT_OK)
        self.assertEqual(len(self.creates("CONSTRAINT")), len(Neo4jSchemaManager.CONSTRAINTS))
        self.assertEqual(len(self.creates("INDEX")), len(Neo4jSchemaManager.INDEXES))
        self.assertIn("Schema ready", self.out.getvalue())

    def test_init_on_a_complete_schema_creates_nothing(self):
        self.assertEqual(self.run_schema("init"), cli.EXIT_OK)
        self.assertEqual((self.creates("CONSTRAINT"), self.creates("INDEX")), ([], []))
        self.assertIn("already complete", self.out.getvalue())

    def test_init_reports_a_constraint_that_cannot_be_created(self):
        self.empty_database()
        self.neo.fail_statement("CREATE CONSTRAINT", ClientError("permission denied"))
        self.assertEqual(self.run_schema("init"), cli.EXIT_FAILED)
        self.assertIn("permission denied", self.err.getvalue())

    def test_init_lists_the_indexes_that_cannot_be_created_and_exits_one(self):
        self.empty_database()
        self.neo.fail_statement("CREATE INDEX", ClientError("no space"))
        self.assertEqual(self.run_schema("init"), cli.EXIT_FAILED)
        out = self.out.getvalue()
        self.assertIn("Could not be created", out)
        self.assertIn("idx_logevent_timestamp", out)
        self.assertIn("no space", out)

    def test_the_elasticsearch_template_status(self):
        self.assertEqual(self.run_schema(target="elastic"), cli.EXIT_OK)
        self.assertIn("is installed", self.out.getvalue())
        self.es.template_present = False
        self.assertEqual(self.run_schema(target="elastic"), cli.EXIT_FAILED)
        self.assertIn("is not installed", self.out.getvalue())
        self.assertEqual(self.neo.statements, [])  # the elastic target does not touch Neo4j

    def test_installing_the_elasticsearch_template(self):
        self.assertEqual(self.run_schema("init", "elastic"), cli.EXIT_OK)
        self.assertEqual(self.es.template_calls, 1)
        self.assertIn("attack-chains-template installed", self.out.getvalue())

    def test_a_refused_template_exits_one_and_says_why(self):
        self.es.template_error = ChainStorageError("security_exception: missing privilege")
        self.assertEqual(self.run_schema("init", "elastic"), cli.EXIT_FAILED)
        self.assertIn("missing privilege", self.err.getvalue())

    def test_all_targets_run_both_and_the_worse_result_counts(self):
        self.es.template_present = False
        self.assertEqual(self.run_schema("status", "all"), cli.EXIT_FAILED)
        out = self.out.getvalue()
        self.assertIn("Neo4j schema is healthy", out)
        self.assertIn("is not installed", out)
        self.assertEqual(self.run_schema("init", "all"), cli.EXIT_OK)

    def test_a_failure_of_the_first_target_is_not_hidden_by_the_success_of_the_second(self):
        self.empty_database()  # Neo4j incomplete, the Elasticsearch template is installed
        self.assertEqual(self.run_schema("status", "all"), cli.EXIT_FAILED)
        self.assertIn("is installed", self.out.getvalue())

    def test_an_unknown_action_or_target_is_a_usage_error_and_connects_to_nothing(self):
        self.assertEqual(self.run_schema("destroy"), cli.EXIT_USAGE)
        self.assertEqual(self.run_schema("status", "mongo"), cli.EXIT_USAGE)
        self.assertEqual(self.run_schema(f"{ESC}[2J"), cli.EXIT_USAGE)
        self.assertNoControlCharacters(self.err.getvalue())
        self.assertEqual(self.neo.statements, [])


class CheckCommand(CliCase):
    def run_check(self, **kwargs):
        return cli._run_check(**{**CHECK, **kwargs})

    def test_everything_in_order(self):
        self.assertEqual(self.run_check(), cli.EXIT_OK)
        out = self.out.getvalue()
        for expected in ("Reachable", "cluster lab", "Alerts in the window", "Index template", "healthy", "Everything the pipeline needs is in place"):
            self.assertIn(expected, out)

    def test_a_problem_exits_one_and_shows_the_error(self):
        self.es.health_answer = {"ok": False, "error": "ConnectionError: connection refused"}
        self.assertEqual(self.run_check(), cli.EXIT_FAILED)
        out = self.out.getvalue()
        self.assertIn("ConnectionError: connection refused", out)
        self.assertIn("Problems found", out)

    def test_an_unreachable_neo4j_is_reported(self):
        from neo4j.exceptions import ServiceUnavailable

        self.neo.verify_error = ServiceUnavailable("no route to host")
        self.assertEqual(self.run_check(), cli.EXIT_FAILED)
        self.assertIn("ServiceUnavailable: no route to host", self.out.getvalue())

    def test_the_window_reaches_the_alert_count(self):
        self.run_check(time_gte="now-1d", time_lte="now", min_risk=25)
        self.assertEqual(self.es.count_calls, [("now-1d", "now", 25)])

    def test_bad_options_are_usage_errors(self):
        self.assertEqual(self.run_check(time_gte="yesterday"), cli.EXIT_USAGE)
        self.assertEqual(self.run_check(min_risk=101), cli.EXIT_USAGE)
        self.assertEqual(self.es.count_calls, [])

    def test_json(self):
        code, stdout = self.run_with_json(cli._run_check, **{**CHECK, "as_json": True})
        report = json.loads(stdout)
        self.assertEqual((code, report["ok"]), (cli.EXIT_OK, True))
        self.assertTrue(report["elasticsearch"]["reachable"] and report["neo4j"]["reachable"])
        self.assertEqual(self.out.getvalue(), "")

    def test_the_rows_of_a_report(self):
        report = {
            "ok": True,
            "elasticsearch": {"reachable": True, "ok": True, "cluster_name": "lab", "version": "8.17.1", "alerts_in_window": 7, "template_installed": False},
            "neo4j": {"reachable": True, "ok": True, "schema": {"status": "incomplete"}, "counts": {"AttackChain": 2, "LogEvent": 9}},
        }
        rows = cli.check_rows(report)
        self.assertIn(("Elasticsearch", "Reachable", "yes (cluster lab, version 8.17.1)", "ok"), rows)
        self.assertIn(("", "Alerts in the window", "7", "ok"), rows)
        self.assertEqual([r[3] for r in rows if r[1] == "Index template"], ["note"])  # not installed: a note, not a failure
        self.assertEqual([r[3] for r in rows if r[1] == "Schema"], ["note"])
        self.assertIn(("", "Graph", "2 AttackChain, 9 LogEvent", "ok"), rows)

    def test_the_rows_of_a_report_with_problems(self):
        report = {
            "ok": False,
            "elasticsearch": {"reachable": True, "ok": False, "error": "the alert indices cannot be read: boom"},
            "neo4j": {"reachable": False, "ok": False, "error": "ServiceUnavailable: down"},
        }
        rows = cli.check_rows(report)
        self.assertIn(("", "Alert indices", "the alert indices cannot be read: boom", "fail"), rows)
        self.assertIn(("Neo4j", "Reachable", "ServiceUnavailable: down", "fail"), rows)

    def test_a_schema_that_cannot_be_read_is_a_failed_row(self):
        report = {"ok": False, "elasticsearch": {"reachable": False, "error": "x"},
                  "neo4j": {"reachable": True, "ok": False, "schema": {"status": "error"}, "error": "RuntimeError: schema check failed: x"}}
        rows = cli.check_rows(report)
        self.assertIn(("", "Schema check", "RuntimeError: schema check failed: x", "fail"), rows)


# ============================================================================ plumbing
class Plumbing(CliCase):
    def test_execute_turns_failures_into_exit_codes(self):
        async def configuration():
            raise ConfigurationError("ELASTIC_HOST: missing")

        async def schema():
            raise SchemaSetupError("no constraints")

        async def boom():
            raise ValueError("bad value")

        async def fine():
            return 7

        self.assertEqual(cli._execute(configuration), cli.EXIT_USAGE)
        self.assertEqual(cli._execute(schema), cli.EXIT_FAILED)
        self.assertEqual(cli._execute(boom), cli.EXIT_FAILED)
        self.assertEqual(cli._execute(fine), 7)
        err = self.err.getvalue()
        for expected in ("ELASTIC_HOST: missing", "Neo4j schema: no constraints", "ValueError: bad value"):
            self.assertIn(expected, err)

    def test_a_multi_line_error_keeps_its_lines(self):
        cli._error("Invalid or missing configuration:\n  - ELASTIC_HOST: Field required\n  - NEO4J_PASSWORD: Field required")
        lines = self.err.getvalue().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(lines[0].startswith("Error:"))

    def test_an_error_message_cannot_inject_markup_or_escape_sequences(self):
        cli._error(f"[bold red]x[/bold red]{ESC}[2J")
        self.assertIn("[bold red]x[/bold red]", self.err.getvalue())
        self.assertNoControlCharacters(self.err.getvalue())

    def test_the_target_index_is_a_pattern_or_the_plain_name(self):
        self.assertEqual(cli._target_description(), "attack-chains-*")
        with mock.patch.dict(os.environ, {"TARGET_INDEX_ROLLOVER": "none"}):
            reset_settings()
            self.assertEqual(cli._target_description(), "attack-chains")


class RobustStreams(unittest.TestCase):
    class Stream:
        def __init__(self, refuse=False):
            self.calls, self.refuse = [], refuse

        def reconfigure(self, **kwargs):
            if self.refuse:
                raise ValueError("cannot reconfigure")
            self.calls.append(kwargs)

    def test_streams_are_told_to_replace_what_they_cannot_encode(self):
        out, err = self.Stream(), self.Stream()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            cli._robust_streams()
        self.assertEqual((out.calls, err.calls), ([{"errors": "replace"}], [{"errors": "replace"}]))

    def test_a_stream_that_cannot_be_reconfigured_is_left_alone(self):
        with mock.patch.object(sys, "stdout", self.Stream(refuse=True)), mock.patch.object(sys, "stderr", io.StringIO()):
            cli._robust_streams()  # no exception


class Wrappers(unittest.TestCase):
    """The typer functions only forward their options; a mismatch with ``_run_*`` would surface only on a real run."""

    def forwards(self, command, runner, **kwargs):
        with mock.patch.object(cli, runner, return_value=3) as run:
            with self.assertRaises(typer.Exit) as caught:
                command(**kwargs)
        self.assertEqual(caught.exception.exit_code, 3)
        run.assert_called_once_with(**kwargs)

    def test_process(self):
        self.forwards(cli.process, "_run_process", time_gte="now-1h", time_lte="now", min_risk=30, max_chains=5,
                      max_chain_size=7, dry_run=True, no_elasticsearch=True, no_neo4j=False, as_json=True, verbose=True)

    def test_show_attack_chain(self):
        self.forwards(cli.show_attack_chain, "_run_show", chain_id="chain-1", min_size=4, as_json=True, verbose=False)

    def test_list_chains(self):
        self.forwards(cli.list_chains, "_run_list", limit=5, min_size=2, min_risk=10, as_json=False, verbose=True)

    def test_export_graphs(self):
        self.forwards(cli.export_graphs, "_run_export", out="graphs.jsonl", limit=50, min_size=3, min_risk=20,
                      overwrite=True, as_json=True, verbose=False)

    def test_schema(self):
        self.forwards(cli.schema, "_run_schema", action="init", target="all", verbose=True)

    def test_check(self):
        self.forwards(cli.check, "_run_check", time_gte="now-1d", time_lte="now", min_risk=5, as_json=True, verbose=False)

    def test_config(self):
        with mock.patch.object(cli, "_run_config", return_value=0) as run:
            with self.assertRaises(typer.Exit) as caught:
                cli.config()
        self.assertEqual(caught.exception.exit_code, 0)
        run.assert_called_once_with()

    @staticmethod
    def declared(command):
        """``{parameter: (default, flags)}`` of a command, as typer was told (an Argument has no flags)."""
        import inspect

        found = {}
        for name, parameter in inspect.signature(command).parameters.items():
            info = parameter.default
            flags = getattr(info, "param_decls", None) or getattr(info, "decls", None) or ()
            found[name] = (info.default, tuple(flags))
        return found

    def test_the_commands_declare_the_defaults_the_tests_assume(self):
        for command, defaults in (
            (cli.process, PROCESS), (cli.show_attack_chain, SHOW), (cli.list_chains, LIST),
            (cli.export_graphs, EXPORT), (cli.check, CHECK),
        ):
            with self.subTest(command=command.__name__):
                self.assertEqual({name: default for name, (default, _) in self.declared(command).items()}, defaults)

    def test_the_flags_are_the_documented_ones(self):
        flags = {
            cli.process: {
                "time_gte": ("--from",), "time_lte": ("--to",), "min_risk": ("--min-risk",), "max_chains": ("--max-chains",),
                "max_chain_size": ("--max-chain-size",), "dry_run": ("--dry-run",), "no_elasticsearch": ("--no-elasticsearch",),
                "no_neo4j": ("--no-neo4j",), "as_json": ("--json",), "verbose": ("--verbose", "-v"),
            },
            cli.show_attack_chain: {
                "chain_id": ("--chain-id", "-c"), "min_size": ("--min-size",), "as_json": ("--json",), "verbose": ("--verbose", "-v"),
            },
            cli.list_chains: {
                "limit": ("--limit", "-n"), "min_size": ("--min-size",), "min_risk": ("--min-risk",),
                "as_json": ("--json",), "verbose": ("--verbose", "-v"),
            },
            cli.export_graphs: {
                "out": ("--out", "-o"), "limit": ("--limit", "-n"), "min_size": ("--min-size",), "min_risk": ("--min-risk",),
                "overwrite": ("--overwrite",), "as_json": ("--json",), "verbose": ("--verbose", "-v"),
            },
            cli.schema: {"action": (), "target": ("--target", "-t"), "verbose": ("--verbose", "-v")},
            cli.check: {
                "time_gte": ("--from",), "time_lte": ("--to",), "min_risk": ("--min-risk",),
                "as_json": ("--json",), "verbose": ("--verbose", "-v"),
            },
        }
        for command, expected in flags.items():
            with self.subTest(command=command.__name__):
                self.assertEqual({name: found for name, (_, found) in self.declared(command).items()}, expected)

    def test_the_commands_are_registered_under_their_names(self):
        from typer.main import get_command

        self.assertEqual(
            set(get_command(cli.app).commands),
            {"process", "show-attack-chain", "list-chains", "export-graphs", "config", "schema", "check"},
        )


class Consoles(unittest.TestCase):
    """Rich turns ":name:" into an emoji unless told not to; names that come from alerts must be printed as they are."""

    def test_neither_console_replaces_emoji_codes(self):
        source = Path(cli.__file__).read_text(encoding="utf-8")
        self.assertRegex(source, r"(?m)^console = Console\(emoji=False\)$")
        self.assertRegex(source, r"(?m)^err_console = Console\(stderr=True, emoji=False\)$")


if __name__ == "__main__":
    unittest.main()
