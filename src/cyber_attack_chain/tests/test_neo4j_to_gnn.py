"""Tests for ``transformers/neo4j_to_gnn.py``: the rows of one chain's graph -> a graph sample."""
import copy
import json
import math
import random
import unittest

from cyber_attack_chain.config.constants import NodeLabel, RelType
from cyber_attack_chain.services.graph_service import GRAPH_QUERIES
from cyber_attack_chain.tests.factories import graph_rows as chain_rows
from cyber_attack_chain.transformers.neo4j_to_gnn import (
    EDGE_ATTRIBUTES,
    EDGE_TYPES,
    NODE_FEATURES,
    NODE_TYPES,
    SAMPLE_FORMAT,
    GraphSampleBuilder as Builder,
    edge_key,
)

LAST_RANK = 13  # impact


def column(sample, label, name):
    """The values of one feature over the nodes of one type, as ``{node id: value}``."""
    table = sample["nodes"][label]
    place = NODE_FEATURES[label].index(name)
    return {node_id: row[place] for node_id, row in zip(table["ids"], table["features"])}


def edges(sample, source, relationship, target):
    table = sample["edges"][edge_key(source, relationship, target)]
    ids = lambda label: sample["nodes"][label]["ids"]  # noqa: E731
    return [(ids(source)[s], ids(target)[t]) for s, t in zip(table["source"], table["target"])]


def assert_well_formed(test, sample):
    """The invariants every sample has, whatever rows it was made from."""
    test.assertEqual(list(sample["nodes"]), list(NODE_TYPES))
    for label in NODE_TYPES:
        table = sample["nodes"][label]
        test.assertEqual(len(table["ids"]), len(table["features"]), label)
        test.assertEqual(len(set(table["ids"])), len(table["ids"]), label)
        for row in table["features"]:
            test.assertEqual(len(row), len(NODE_FEATURES[label]), label)
            for value in row:
                test.assertIsInstance(value, float)
                test.assertTrue(math.isfinite(value))
                test.assertNotEqual(repr(value), "-0.0")
    test.assertEqual(list(sample["edges"]), [edge_key(*kind) for kind in EDGE_TYPES])
    for source, relationship, target in EDGE_TYPES:
        table = sample["edges"][edge_key(source, relationship, target)]
        test.assertEqual(len(table["source"]), len(table["target"]))
        test.assertTrue(all(0 <= place < len(sample["nodes"][source]["ids"]) for place in table["source"]))
        test.assertTrue(all(0 <= place < len(sample["nodes"][target]["ids"]) for place in table["target"]))
        if (source, relationship, target) not in EDGE_ATTRIBUTES:  # only correlations may repeat a pair (one per kind of evidence)
            test.assertEqual(len(set(zip(table["source"], table["target"]))), len(table["source"]))
    json.dumps(sample, allow_nan=False)


class Shape(unittest.TestCase):
    def setUp(self):
        self.sample = Builder.build(chain_rows())

    def test_it_says_what_it_is(self):
        self.assertEqual(self.sample["format"], SAMPLE_FORMAT)
        self.assertEqual(self.sample["chainId"], "chain-abc")
        self.assertEqual(
            set(self.sample), {"format", "chainId", "chain", "nodeFeatureNames", "nodes", "edgeAttributeNames", "edges"}
        )

    def test_every_node_type_is_there_with_one_feature_row_per_node(self):
        self.assertEqual(list(self.sample["nodes"]), list(NODE_TYPES))
        for label in NODE_TYPES:
            table = self.sample["nodes"][label]
            self.assertEqual(len(table["ids"]), len(table["features"]), label)
            self.assertEqual(len(set(table["ids"])), len(table["ids"]), label)
            for row in table["features"]:
                self.assertEqual(len(row), len(NODE_FEATURES[label]), label)
            self.assertEqual(self.sample["nodeFeatureNames"][label], list(NODE_FEATURES[label]))

    def test_every_edge_type_is_there_and_all_its_ends_are_nodes(self):
        self.assertEqual(list(self.sample["edges"]), [edge_key(*kind) for kind in EDGE_TYPES])
        for source, relationship, target in EDGE_TYPES:
            table = self.sample["edges"][edge_key(source, relationship, target)]
            self.assertEqual(len(table["source"]), len(table["target"]))
            self.assertTrue(all(0 <= place < len(self.sample["nodes"][source]["ids"]) for place in table["source"]))
            self.assertTrue(all(0 <= place < len(self.sample["nodes"][target]["ids"]) for place in table["target"]))

    def test_only_correlation_edges_carry_attributes(self):
        for kind in EDGE_TYPES:
            table = self.sample["edges"][edge_key(*kind)]
            self.assertEqual("attributes" in table, kind in EDGE_ATTRIBUTES, kind)
            if "attributes" in table:
                self.assertEqual(len(table["attributes"]), len(table["source"]))
        self.assertEqual(
            self.sample["edgeAttributeNames"], {"LogEvent|CORRELATED_WITH|LogEvent": ["lineage", "lateral", "host_session"]}
        )

    def test_it_is_plain_json_with_no_nan_and_no_negative_zero(self):
        text = json.dumps(self.sample, allow_nan=False)
        self.assertNotIn("-0.0,", text)
        self.assertNotIn("-0.0]", text)
        self.assertEqual(json.loads(text), self.sample)

    def test_a_calculation_that_comes_out_as_negative_zero_is_zero(self):
        rows = chain_rows()
        rows["events"][1]["timestamp"] = "2026-10-01T18:00:00Z"  # cos(3 pi / 2) is -1.8e-16, which rounds to -0.0
        sample = Builder.build(rows)
        self.assertEqual(column(sample, "LogEvent", "hourCos")["ev-1"], 0.0)
        assert_well_formed(self, sample)
        self.assertNotIn("-0.0", json.dumps(sample))

    def test_every_feature_is_a_finite_number(self):
        for label in NODE_TYPES:
            for row in self.sample["nodes"][label]["features"]:
                for value in row:
                    self.assertIsInstance(value, float)
                    self.assertTrue(math.isfinite(value))

    def test_the_names_and_relationships_are_the_constants(self):
        known_types = {v for k, v in vars(NodeLabel).items() if k.isupper()}
        known_relationships = {v for k, v in vars(RelType).items() if k.isupper()}
        self.assertLessEqual(set(NODE_TYPES), known_types)
        self.assertEqual(set(NODE_FEATURES), set(NODE_TYPES))
        for source, relationship, target in EDGE_TYPES:
            self.assertIn(relationship, known_relationships)
            self.assertIn(source, NODE_TYPES)
            self.assertIn(target, NODE_TYPES)

    def test_the_builder_reads_exactly_the_rows_the_graph_service_produces(self):
        class Spy(dict):
            read = set()

            def get(self, key, default=None):
                Spy.read.add(key)
                return super().get(key, default)

        Builder.build(Spy(chain_rows()))
        self.assertEqual(Spy.read, {name for name, _ in GRAPH_QUERIES})


class EventFeatures(unittest.TestCase):
    def setUp(self):
        self.sample = Builder.build(chain_rows())
        self.table = self.sample["nodes"]["LogEvent"]

    def row(self, event):
        return dict(zip(NODE_FEATURES["LogEvent"], self.table["features"][self.table["ids"].index(event)]))

    def test_events_are_in_chronological_order(self):
        self.assertEqual(self.table["ids"], ["ev-0", "ev-1", "ev-2"])

    def test_risk_and_severity_are_scaled_and_say_whether_they_are_known(self):
        first, third = self.row("ev-0"), self.row("ev-2")
        self.assertEqual((first["riskScore"], first["riskKnown"]), (0.21, 1.0))
        self.assertEqual((first["severity"], first["severityKnown"]), (0.0, 1.0))  # low
        self.assertEqual((self.row("ev-1")["severity"], self.row("ev-1")["riskScore"]), (round(2 / 3, 6), 0.73))
        self.assertEqual((third["riskScore"], third["riskKnown"], third["severity"], third["severityKnown"]), (0.0, 0.0, 0.0, 0.0))

    def test_position_runs_from_zero_to_one(self):
        self.assertEqual([self.row(e)["position"] for e in ("ev-0", "ev-1", "ev-2")], [0.0, 0.5, 1.0])

    def test_elapsed_time_is_log_of_one_plus_seconds_since_the_first_event(self):
        self.assertEqual([self.row(e)["elapsedLog1p"] for e in ("ev-0", "ev-1", "ev-2")],
                         [0.0, round(math.log1p(1800), 6), round(math.log1p(3600), 6)])

    def test_the_time_of_day_is_a_point_on_a_circle(self):
        for event, hours in (("ev-0", 10.0), ("ev-1", 10.5), ("ev-2", 11.0)):
            angle = 2 * math.pi * hours / 24
            self.assertEqual((self.row(event)["hourSin"], self.row(event)["hourCos"]), (round(math.sin(angle), 6), round(math.cos(angle), 6)))

    def test_midnight_is_next_to_a_minute_past_midnight(self):
        rows = chain_rows()
        rows["events"] = [
            {"id": "late", "position": 0, "timestamp": "2026-10-01T23:59:00Z"},
            {"id": "early", "position": 1, "timestamp": "2026-10-02T00:01:00Z"},
        ]
        sample = Builder.build(rows)
        sines = column(sample, "LogEvent", "hourSin")
        cosines = column(sample, "LogEvent", "hourCos")
        self.assertLess(math.dist((sines["late"], cosines["late"]), (sines["early"], cosines["early"])), 0.01)

    def test_techniques_and_the_earliest_tactic_of_the_event(self):
        self.assertEqual(self.row("ev-0")["techniqueCount"], 1.0)
        self.assertEqual(self.row("ev-1")["techniqueCount"], 2.0)
        self.assertEqual(self.row("ev-2")["techniqueCount"], 0.0)
        self.assertEqual((self.row("ev-0")["tacticRank"], self.row("ev-0")["tacticKnown"]), (round(2 / LAST_RANK, 6), 1.0))  # initial access
        self.assertEqual(self.row("ev-1")["tacticRank"], round(3 / LAST_RANK, 6))  # execution beats command and control
        self.assertEqual((self.row("ev-2")["tacticRank"], self.row("ev-2")["tacticKnown"]), (0.0, 0.0))

    def test_risk_above_the_scale_is_limited_to_one(self):
        rows = chain_rows()
        rows["events"][0]["riskScore"] = 250
        rows["events"][1]["riskScore"] = -5
        sample = Builder.build(rows)
        self.assertEqual(column(sample, "LogEvent", "riskScore")["ev-0"], 1.0)
        self.assertEqual(column(sample, "LogEvent", "riskScore")["ev-1"], 0.0)

    def test_a_single_event_chain_has_position_zero(self):
        rows = chain_rows()
        rows["events"] = rows["events"][:1]
        self.assertEqual(column(Builder.build(rows), "LogEvent", "position"), {"ev-0": 0.0})

    def test_an_event_without_a_usable_time_gets_neutral_time_features(self):
        rows = chain_rows()
        rows["events"][1]["timestamp"] = "garbage"
        sample = Builder.build(rows)
        self.assertEqual(column(sample, "LogEvent", "elapsedLog1p")["ev-1"], 0.0)
        self.assertEqual((column(sample, "LogEvent", "hourSin")["ev-1"], column(sample, "LogEvent", "hourCos")["ev-1"]), (0.0, 0.0))

    def test_an_unknown_severity_is_not_known(self):
        rows = chain_rows()
        rows["events"][0]["severity"] = "catastrophic"
        sample = Builder.build(rows)
        self.assertEqual((column(sample, "LogEvent", "severity")["ev-0"], column(sample, "LogEvent", "severityKnown")["ev-0"]), (0.0, 0.0))

    def test_the_four_severities_are_evenly_spread(self):
        rows = chain_rows()
        rows["events"] = [
            {"id": f"ev-{n}", "position": n, "timestamp": f"2026-10-01T10:0{n}:00Z", "severity": name}
            for n, name in enumerate(["low", "medium", "HIGH", "Critical"])
        ]
        values = column(Builder.build(rows), "LogEvent", "severity")
        self.assertEqual(list(values.values()), [0.0, round(1 / 3, 6), round(2 / 3, 6), 1.0])


class ResourceFeatures(unittest.TestCase):
    def setUp(self):
        self.sample = Builder.build(chain_rows())

    def test_nodes_are_listed_by_id(self):
        nodes = self.sample["nodes"]
        self.assertEqual(nodes["Host"]["ids"], ["host-1", "host-2"])
        self.assertEqual(nodes["Process"]["ids"], ["proc-a", "proc-b", "proc-root"])
        self.assertEqual(nodes["User"]["ids"], ["user-1"])
        self.assertEqual(nodes["File"]["ids"], ["file-1"])
        self.assertEqual(nodes["NetworkFlow"]["ids"], ["flow-1"])

    def test_a_host_knows_its_share_of_the_events_and_its_addresses(self):
        self.assertEqual(column(self.sample, "Host", "eventShare"), {"host-1": round(2 / 3, 6), "host-2": round(1 / 3, 6)})
        self.assertEqual(column(self.sample, "Host", "ipCount"), {"host-1": 2.0, "host-2": 1.0})

    def test_a_process_knows_whether_it_has_a_command_line_a_parent_and_raised_alerts(self):
        self.assertEqual(column(self.sample, "Process", "hasCommandLine"), {"proc-a": 1.0, "proc-b": 1.0, "proc-root": 0.0})
        self.assertEqual(column(self.sample, "Process", "hasParent"), {"proc-a": 1.0, "proc-b": 1.0, "proc-root": 0.0})
        self.assertEqual(column(self.sample, "Process", "isStub"), {"proc-a": 0.0, "proc-b": 0.0, "proc-root": 1.0})
        self.assertEqual(column(self.sample, "Process", "eventShare")["proc-root"], 0.0)

    def test_a_stub_parent_keeps_what_the_database_said_about_its_command_line(self):
        rows = chain_rows()
        rows["parents"][0]["parentHasCommandLine"] = True
        self.assertEqual(column(Builder.build(rows), "Process", "hasCommandLine")["proc-root"], 1.0)

    def test_user_file_and_flow_features(self):
        self.assertEqual(column(self.sample, "User", "hasDomain"), {"user-1": 1.0})
        self.assertEqual(column(self.sample, "File", "hasPath"), {"file-1": 1.0})
        self.assertEqual(column(self.sample, "File", "hasHash"), {"file-1": 0.0})
        self.assertEqual(column(self.sample, "NetworkFlow", "dstPort"), {"flow-1": round(445 / 65535, 6)})
        self.assertEqual(column(self.sample, "NetworkFlow", "dstPortKnown"), {"flow-1": 1.0})

    def test_a_flow_without_a_port_says_so(self):
        rows = chain_rows()
        rows["resources"][-1]["dstPort"] = None
        sample = Builder.build(rows)
        self.assertEqual((column(sample, "NetworkFlow", "dstPort")["flow-1"], column(sample, "NetworkFlow", "dstPortKnown")["flow-1"]), (0.0, 0.0))

    def test_a_port_beyond_the_range_is_limited(self):
        rows = chain_rows()
        rows["resources"][-1]["dstPort"] = 10**9
        self.assertEqual(column(Builder.build(rows), "NetworkFlow", "dstPort")["flow-1"], 1.0)

    def test_the_edges_that_attach_resources_to_events(self):
        self.assertEqual(edges(self.sample, "LogEvent", "HAS_HOST", "Host"), [("ev-0", "host-1"), ("ev-1", "host-1"), ("ev-2", "host-2")])
        self.assertEqual(edges(self.sample, "LogEvent", "HAS_PROCESS", "Process"), [("ev-0", "proc-a"), ("ev-1", "proc-b")])
        self.assertEqual(edges(self.sample, "LogEvent", "HAS_USER", "User"), [("ev-0", "user-1")])
        self.assertEqual(edges(self.sample, "LogEvent", "HAS_FILE", "File"), [("ev-1", "file-1")])
        self.assertEqual(edges(self.sample, "LogEvent", "HAS_NETWORK_FLOW", "NetworkFlow"), [("ev-2", "flow-1")])

    def test_process_lineage(self):
        self.assertEqual(edges(self.sample, "Process", "PARENT_OF", "Process"), [("proc-a", "proc-b"), ("proc-root", "proc-a")])

    def test_a_process_that_is_its_own_parent_is_not_an_edge(self):
        rows = chain_rows()
        rows["parents"].append({"parentId": "proc-b", "childId": "proc-b"})
        self.assertEqual(len(edges(Builder.build(rows), "Process", "PARENT_OF", "Process")), 2)

    def shared(self, *resource_rows):
        """A two-event chain whose resource rows are ``resource_rows`` (rows are given the event ids ev-0, ev-1)."""
        rows = chain_rows()
        rows["events"] = rows["events"][:2]
        rows["resources"] = list(resource_rows)
        rows["parents"], rows["eventTechniques"], rows["techniques"], rows["sequence"] = [], [], [], []
        return Builder.build(rows)

    def test_a_node_several_events_share_keeps_the_most_the_rows_say_whatever_their_order(self):
        for first, second in (("strong", "weak"), ("weak", "strong")):
            with self.subTest(first=first):
                row = {
                    "strong": dict(ipCount=3, hasCommandLine=True, hasDomain=True, hasPath=True, hasHash=True, dstPort=445),
                    "weak": dict(ipCount=0, hasCommandLine=False, hasDomain=False, hasPath=False, hasHash=False, dstPort=None),
                }
                rows = []
                for event, kind in (("ev-0", first), ("ev-1", second)):
                    for relationship, node in (
                        ("HAS_HOST", "n-host"), ("HAS_PROCESS", "n-proc"), ("HAS_USER", "n-user"),
                        ("HAS_FILE", "n-file"), ("HAS_NETWORK_FLOW", "n-flow"),
                    ):
                        rows.append({"eventId": event, "relationship": relationship, "id": node, **row[kind]})
                sample = self.shared(*rows)
                self.assertEqual(column(sample, "Host", "ipCount"), {"n-host": 3.0})
                self.assertEqual(column(sample, "Process", "hasCommandLine"), {"n-proc": 1.0})
                self.assertEqual(column(sample, "User", "hasDomain"), {"n-user": 1.0})
                self.assertEqual(column(sample, "File", "hasPath"), {"n-file": 1.0})
                self.assertEqual(column(sample, "File", "hasHash"), {"n-file": 1.0})
                self.assertEqual(column(sample, "NetworkFlow", "dstPort"), {"n-flow": round(445 / 65535, 6)})
                self.assertEqual(column(sample, "NetworkFlow", "dstPortKnown"), {"n-flow": 1.0})
                self.assertEqual(column(sample, "Host", "eventShare"), {"n-host": 1.0})  # both events
                assert_well_formed(self, sample)

    def test_a_resource_row_repeated_is_one_edge(self):
        rows = chain_rows()
        rows["resources"] += copy.deepcopy(rows["resources"])
        sample = Builder.build(rows)
        self.assertEqual(len(edges(sample, "LogEvent", "HAS_HOST", "Host")), 3)
        self.assertEqual(column(sample, "Host", "eventShare")["host-1"], round(2 / 3, 6))


class TechniqueFeatures(unittest.TestCase):
    def setUp(self):
        self.sample = Builder.build(chain_rows())

    def test_techniques_and_tactics_are_listed(self):
        self.assertEqual(self.sample["nodes"]["Technique"]["ids"], ["T1059", "T1059.001", "T1566"])
        self.assertEqual(self.sample["nodes"]["Tactic"]["ids"], ["TA0001", "TA0002", "TA0011"])  # in kill-chain order

    def test_a_technique_knows_its_share_whether_it_is_a_sub_technique_and_its_earliest_tactic(self):
        self.assertEqual(column(self.sample, "Technique", "eventShare"), {"T1059": round(1 / 3, 6), "T1059.001": round(1 / 3, 6), "T1566": round(1 / 3, 6)})
        self.assertEqual(column(self.sample, "Technique", "isSubtechnique"), {"T1059": 0.0, "T1059.001": 1.0, "T1566": 0.0})
        self.assertEqual(
            column(self.sample, "Technique", "tacticRank"),
            {"T1059": round(3 / LAST_RANK, 6), "T1059.001": round(3 / LAST_RANK, 6), "T1566": round(2 / LAST_RANK, 6)},
        )
        self.assertEqual(set(column(self.sample, "Technique", "tacticKnown").values()), {1.0})

    def test_a_tactic_is_its_place_in_the_kill_chain(self):
        self.assertEqual(
            column(self.sample, "Tactic", "rank"),
            {"TA0001": round(2 / LAST_RANK, 6), "TA0002": round(3 / LAST_RANK, 6), "TA0011": round(11 / LAST_RANK, 6)},
        )
        self.assertEqual(set(column(self.sample, "Tactic", "rankKnown").values()), {1.0})

    def test_the_edges_between_events_techniques_and_tactics(self):
        self.assertEqual(
            edges(self.sample, "LogEvent", "USES_TTP", "Technique"),
            [("ev-0", "T1566"), ("ev-1", "T1059"), ("ev-1", "T1059.001")],
        )
        self.assertEqual(
            edges(self.sample, "Technique", "IN_TACTIC", "Tactic"),
            [("T1059", "TA0002"), ("T1059", "TA0011"), ("T1059.001", "TA0002"), ("T1566", "TA0001")],
        )
        self.assertEqual(edges(self.sample, "Technique", "SUBTECHNIQUE_OF", "Technique"), [("T1059.001", "T1059")])

    def test_a_tactic_without_a_rank_is_unknown_not_first(self):
        rows = chain_rows()
        rows["techniques"].append({"id": "T1566", "tacticId": "Custom tactic", "tacticRank": None, "parentId": None})
        sample = Builder.build(rows)
        self.assertEqual((column(sample, "Tactic", "rank")["Custom tactic"], column(sample, "Tactic", "rankKnown")["Custom tactic"]), (0.0, 0.0))
        self.assertEqual(sample["nodes"]["Tactic"]["ids"][-1], "Custom tactic")  # unknown ranks last
        self.assertEqual(column(sample, "Technique", "tacticRank")["T1566"], round(2 / LAST_RANK, 6))  # and does not disturb the technique

    def test_a_technique_row_repeated_counts_once(self):
        rows = chain_rows()
        rows["eventTechniques"] += copy.deepcopy(rows["eventTechniques"])
        sample = Builder.build(rows)
        self.assertEqual(column(sample, "LogEvent", "techniqueCount"), {"ev-0": 1.0, "ev-1": 2.0, "ev-2": 0.0})
        self.assertEqual(len(edges(sample, "LogEvent", "USES_TTP", "Technique")), 3)
        assert_well_formed(self, sample)

    def test_a_technique_is_not_its_own_parent(self):
        rows = chain_rows()
        rows["techniques"].append({"id": "T1566", "tacticId": "TA0001", "tacticRank": 2, "parentId": "T1566"})
        sample = Builder.build(rows)
        self.assertEqual(edges(sample, "Technique", "SUBTECHNIQUE_OF", "Technique"), [("T1059.001", "T1059")])
        self.assertEqual(column(sample, "Technique", "isSubtechnique")["T1566"], 0.0)

    def test_a_tactic_without_a_stored_rank_has_its_place_in_the_kill_chain(self):
        rows = chain_rows()
        rows["techniques"].append({"id": "T1566", "tacticId": "TA0003", "tacticRank": None, "parentId": None})  # persistence: 4th
        sample = Builder.build(rows)
        self.assertEqual(column(sample, "Tactic", "rank")["TA0003"], round(4 / LAST_RANK, 6))
        self.assertEqual(column(sample, "Tactic", "rankKnown")["TA0003"], 1.0)

    def test_the_rank_the_database_stores_is_the_one_used(self):
        rows = chain_rows()
        rows["techniques"].append({"id": "T1566", "tacticId": "TA0003", "tacticRank": 7, "parentId": None})
        self.assertEqual(column(Builder.build(rows), "Tactic", "rank")["TA0003"], round(7 / LAST_RANK, 6))

    def test_a_parent_technique_no_event_uses_is_still_a_node(self):
        rows = chain_rows()
        rows["eventTechniques"] = [row for row in rows["eventTechniques"] if row["id"] != "T1059"]
        rows["techniques"] = [row for row in rows["techniques"] if row["id"] != "T1059" or row["tacticId"] != "TA0011"]
        sample = Builder.build(rows)
        self.assertIn("T1059", sample["nodes"]["Technique"]["ids"])
        self.assertEqual(column(sample, "Technique", "eventShare")["T1059"], 0.0)
        self.assertEqual(edges(sample, "Technique", "SUBTECHNIQUE_OF", "Technique"), [("T1059.001", "T1059")])

    def test_a_technique_with_a_parent_is_a_sub_technique_even_if_the_event_row_said_otherwise(self):
        rows = chain_rows()
        for row in rows["eventTechniques"]:
            row["isSubtechnique"] = False
        self.assertEqual(column(Builder.build(rows), "Technique", "isSubtechnique")["T1059.001"], 1.0)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.sample = Builder.build(chain_rows())

    def test_the_chronological_order(self):
        self.assertEqual(edges(self.sample, "LogEvent", "PRECEDES", "LogEvent"), [("ev-0", "ev-1"), ("ev-1", "ev-2")])

    def test_each_correlation_is_one_hot_over_the_kind_of_evidence(self):
        table = self.sample["edges"]["LogEvent|CORRELATED_WITH|LogEvent"]
        pairs = edges(self.sample, "LogEvent", "CORRELATED_WITH", "LogEvent")
        by_pair = {pair: attributes for pair, attributes in zip(pairs, table["attributes"])}
        self.assertEqual(by_pair[("ev-0", "ev-1")], [1.0, 0.0, 0.0])  # lineage
        self.assertEqual(by_pair[("ev-1", "ev-2")], [0.0, 1.0, 0.0])  # lateral
        self.assertEqual(by_pair[("ev-0", "ev-2")], [0.0, 0.0, 1.0])  # host_session

    def test_two_kinds_of_evidence_between_the_same_events_are_two_edges(self):
        rows = chain_rows()
        rows["sequence"].append({"source": "ev-0", "target": "ev-1", "relationship": "CORRELATED_WITH", "reason": "host_session", "step": None})
        table = Builder.build(rows)["edges"]["LogEvent|CORRELATED_WITH|LogEvent"]
        self.assertEqual(len(table["source"]), 4)

    def test_a_kind_of_evidence_the_sample_does_not_know_is_an_edge_with_no_hot_bit(self):
        rows = chain_rows()
        rows["sequence"].append({"source": "ev-2", "target": "ev-0", "relationship": "CORRELATED_WITH", "reason": "telepathy", "step": None})
        table = Builder.build(rows)["edges"]["LogEvent|CORRELATED_WITH|LogEvent"]
        self.assertIn([0.0, 0.0, 0.0], table["attributes"])

    def test_an_edge_to_an_event_the_chain_does_not_contain_is_left_out(self):
        rows = chain_rows()
        rows["sequence"] += [
            {"source": "ev-0", "target": "ev-elsewhere", "relationship": "PRECEDES", "reason": None, "step": 5},
            {"source": "ev-elsewhere", "target": "ev-1", "relationship": "CORRELATED_WITH", "reason": "lineage", "step": None},
        ]
        sample = Builder.build(rows)
        self.assertEqual(len(sample["edges"]["LogEvent|PRECEDES|LogEvent"]["source"]), 2)
        self.assertEqual(len(sample["edges"]["LogEvent|CORRELATED_WITH|LogEvent"]["source"]), 3)

    def test_a_relationship_that_is_neither_is_ignored(self):
        rows = chain_rows()
        rows["sequence"].append({"source": "ev-0", "target": "ev-2", "relationship": "FOLLOWS", "reason": None, "step": 9})
        sample = Builder.build(rows)
        self.assertEqual(len(sample["edges"]["LogEvent|PRECEDES|LogEvent"]["source"]), 2)

    def test_the_order_of_precedence_follows_the_step_not_the_row_order(self):
        rows = chain_rows()
        rows["sequence"].reverse()
        sample = Builder.build(rows)
        self.assertEqual(edges(sample, "LogEvent", "PRECEDES", "LogEvent"), [("ev-0", "ev-1"), ("ev-1", "ev-2")])


class TheChain(unittest.TestCase):
    def test_the_facts_about_the_chain(self):
        chain = Builder.build(chain_rows())["chain"]
        self.assertEqual(
            chain,
            {
                "size": 3, "totalSize": 3, "truncated": False, "maxRiskScore": 73, "strongLinks": 2, "weakOnly": False,
                "firstTimestamp": "2026-10-01T10:00:00Z", "lastTimestamp": "2026-10-01T11:00:00Z",
                "spanSeconds": 3600.0, "tactics": ["TA0001", "TA0002"],
            },
        )

    def test_the_span_keeps_fractions_of_a_second(self):
        rows = chain_rows()
        rows["events"][0]["timestamp"] = "2026-10-01T10:00:00.250Z"
        rows["events"][1]["timestamp"] = "2026-10-01T10:00:00.500Z"
        rows["events"][2]["timestamp"] = "2026-10-01T10:00:00.500Z"
        self.assertEqual(Builder.build(rows)["chain"]["spanSeconds"], 0.25)

    def test_a_truncated_chain_says_how_big_it_really_was(self):
        rows = chain_rows()
        rows["chain"].update(truncated=True, totalSize=250)
        chain = Builder.build(rows)["chain"]
        self.assertEqual((chain["size"], chain["totalSize"], chain["truncated"]), (3, 250, True))

    def test_a_total_smaller_than_what_is_there_is_not_believed(self):
        rows = chain_rows()
        rows["chain"]["totalSize"] = 1
        self.assertEqual(Builder.build(rows)["chain"]["totalSize"], 3)

    def test_only_attack_tactic_ids_are_kept(self):
        rows = chain_rows()
        rows["chain"]["tactics"] = ["TA0002", "ta0002", "Execution", "TA9999", "free text", None, 7, "TA0011"]
        self.assertEqual(Builder.build(rows)["chain"]["tactics"], ["TA0002", "TA0011"])

    def test_a_missing_or_malformed_summary_does_not_fail_the_sample(self):
        rows = chain_rows()
        rows["chain"] = {"chainId": "chain-abc", "tactics": "TA0002", "maxRiskScore": "high", "strongLinks": None}
        chain = Builder.build(rows)["chain"]
        self.assertEqual((chain["maxRiskScore"], chain["strongLinks"], chain["tactics"], chain["truncated"]), (None, None, [], False))
        self.assertEqual(chain["size"], 3)

    def test_a_chain_without_an_id_is_refused(self):
        for header in ({}, {"chainId": ""}, {"chainId": None}, {"chainId": 7}, None):
            rows = chain_rows()
            rows["chain"] = header
            with self.assertRaises(ValueError):
                Builder.build(rows)

    def test_a_chain_without_events_is_refused(self):
        for events in ([], None, [{"id": None}, {"position": 1}, "junk"]):
            rows = chain_rows()
            rows["events"] = events
            with self.assertRaises(ValueError):
                Builder.build(rows)


class Robustness(unittest.TestCase):
    def test_events_without_a_position_come_last_in_id_order_and_duplicates_count_once(self):
        rows = chain_rows()
        rows["events"] = [
            {"id": "b", "position": None, "timestamp": "2026-10-01T10:00:00Z"},
            {"id": "a", "timestamp": "2026-10-01T10:00:00Z"},
            {"id": "z", "position": 0, "timestamp": "2026-10-01T10:00:00Z"},
            {"id": "m", "position": 3, "timestamp": "2026-10-01T10:00:00Z"},
            {"id": "z", "position": 5, "timestamp": "2026-10-01T10:00:00Z"},  # a repeat: the first row of an event counts
        ]
        self.assertEqual(Builder.build(rows)["nodes"]["LogEvent"]["ids"], ["z", "m", "a", "b"])

    # rows that cannot be used, per section (a row that is fine for one section is no junk for another)
    JUNK = {
        "events": [None, "text", 3, [], {}, {"id": 5}, {"id": ""}, {"position": 1}],
        "resources": [
            None, "text", {}, {"eventId": ["x"], "relationship": ["y"], "id": {}},
            {"eventId": "ev-0", "relationship": "HAS_NOTHING", "id": "x"},
            {"eventId": "ev-nowhere", "relationship": "HAS_HOST", "id": "host-9"},
            {"eventId": "ev-0", "relationship": "HAS_HOST", "id": ""},
            {"eventId": "ev-0", "relationship": "HAS_HOST", "id": 12},
        ],
        "parents": [None, "text", {}, {"parentId": "p"}, {"childId": "c"}, {"parentId": 1, "childId": 2}, {"parentId": "same", "childId": "same"}],
        "eventTechniques": [
            None, "text", {}, {"eventId": "ev-nowhere", "id": "T9999"}, {"eventId": "ev-0"},
            {"eventId": ["x"], "id": ["y"]}, {"eventId": "ev-0", "id": ""},
        ],
        "techniques": [None, "text", {}, {"id": ""}, {"id": 5}, {"tacticId": "TA0001"}],
        "sequence": [
            None, "text", {}, {"source": "ev-0"},
            {"source": "ev-0", "target": "ev-nowhere", "relationship": "PRECEDES"},
            {"source": ["a"], "target": ["b"], "relationship": "PRECEDES"},
            {"source": "ev-0", "target": "ev-1", "relationship": "FOLLOWS"},
        ],
    }

    def test_rows_that_do_not_fit_are_skipped_not_fatal(self):
        rows = chain_rows()
        for key, junk in self.JUNK.items():
            rows[key] = list(rows[key]) + junk
        sample = Builder.build(rows)
        self.assertEqual(sample, Builder.build(chain_rows()))
        assert_well_formed(self, sample)

    def test_a_section_that_is_not_a_list_is_an_empty_section(self):
        for key in self.JUNK:
            rows = chain_rows()
            rows[key] = "not rows" if key != "events" else None
            if key == "events":
                with self.assertRaises(ValueError):
                    Builder.build(rows)
            else:
                Builder.build(rows)

    def test_missing_sections_are_empty_sections(self):
        rows = {"chain": {"chainId": "c"}, "events": [{"id": "ev-0", "position": 0, "timestamp": "2026-10-01T10:00:00Z"}]}
        sample = Builder.build(rows)
        self.assertEqual(sample["nodes"]["LogEvent"]["ids"], ["ev-0"])
        for label in NODE_TYPES[1:]:
            self.assertEqual(sample["nodes"][label], {"ids": [], "features": []}, label)
        self.assertEqual({len(t["source"]) for t in sample["edges"].values()}, {0})

    def test_numbers_that_are_not_numbers_are_unknown(self):
        rows = chain_rows()
        rows["events"][0]["riskScore"] = "73"
        rows["events"][1]["riskScore"] = float("nan")
        rows["events"][2]["riskScore"] = True
        self.assertEqual(set(column(Builder.build(rows), "LogEvent", "riskKnown").values()), {0.0})

    def test_text_the_database_returns_by_mistake_never_reaches_the_sample(self):
        rows = chain_rows()
        for row in rows["resources"]:
            row.update(commandLine="powershell -enc SECRET-TOKEN", username="alice-secret", hostname="payroll-db", path="C:/secrets")
        rows["events"][0].update(ruleName="Secret rule", commandLine="SECRET-TOKEN")
        text = json.dumps(Builder.build(rows))
        for secret in ("SECRET-TOKEN", "alice-secret", "payroll-db", "C:/secrets", "Secret rule"):
            self.assertNotIn(secret, text)

    def test_the_input_is_not_changed(self):
        rows = chain_rows()
        original = copy.deepcopy(rows)
        Builder.build(rows)
        self.assertEqual(rows, original)


def messy_rows():
    """``chain_rows`` plus what a database may legitimately return twice or in several ways."""
    rows = chain_rows()
    rows["resources"] += copy.deepcopy(rows["resources"])  # every row twice
    rows["resources"].append({"eventId": "ev-2", "relationship": "HAS_PROCESS", "id": "proc-b", "hasCommandLine": False})
    rows["techniques"] += [
        {"id": "T1059.001", "tacticId": "TA0002", "tacticRank": 3, "parentId": "T1059.002"},  # a second parent
        {"id": "T1059.001", "tacticId": "TA0002", "tacticRank": 3, "parentId": "T1059"},  # the same row again
    ]
    rows["parents"].append({"parentId": "proc-root", "childId": "proc-b", "parentHasCommandLine": False})
    rows["sequence"].append({"source": "ev-0", "target": "ev-2", "relationship": "CORRELATED_WITH", "reason": "lineage", "step": None})
    return rows


class Determinism(unittest.TestCase):
    def test_the_order_of_the_rows_does_not_matter(self):
        for make in (chain_rows, messy_rows):
            expected = Builder.build(make())
            assert_well_formed(self, expected)
            generator = random.Random(2026)
            for _ in range(40):
                rows = make()
                for key in ("events", "resources", "parents", "eventTechniques", "techniques", "sequence"):
                    generator.shuffle(rows[key])
                self.assertEqual(Builder.build(rows), expected, make.__name__)

    def test_a_sample_made_of_messy_rows_is_well_formed(self):
        sample = Builder.build(messy_rows())
        assert_well_formed(self, sample)
        self.assertEqual(
            edges(sample, "Technique", "SUBTECHNIQUE_OF", "Technique"), [("T1059.001", "T1059"), ("T1059.001", "T1059.002")]
        )

    def test_building_twice_gives_the_same_sample(self):
        self.assertEqual(Builder.build(chain_rows()), Builder.build(chain_rows()))


if __name__ == "__main__":
    unittest.main()
