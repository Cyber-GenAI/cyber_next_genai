"""
Tests for ``transformers/sepses_to_neo4j.py``: the Cypher that stores an attack chain.

No database is involved, so the statements are checked for what can be checked without one:
their shape (every parameter provided, every field read present, labels from the constants,
brackets balanced, no data in the query text), what the parameters contain, and that the client
runs them in one transaction.  Whether Neo4j accepts them is not tested here.
"""
import copy
import math
import os
import re
import unittest

for _name, _value in (
    ("ELASTIC_HOST", "https://es.test:9200"),
    ("ELASTIC_USER", "test"),
    ("ELASTIC_PASSWORD", "test"),
    ("NEO4J_PASSWORD", "test"),
):
    os.environ.setdefault(_name, _value)

from neo4j.exceptions import ClientError  # noqa: E402

from cyber_attack_chain.clients.neo4j_client import Neo4jClient  # noqa: E402
from cyber_attack_chain.config.constants import NodeLabel, RelType  # noqa: E402
from cyber_attack_chain.correlation.chain_correlator import AttackChainCorrelator, CorrelationConfig  # noqa: E402
from cyber_attack_chain.models.threat import AttackChain  # noqa: E402
from cyber_attack_chain.tests.factories import (  # noqa: E402
    T0,
    alert,
    minutes,
    process_fields,
    scenario,
    threat,
)
from cyber_attack_chain.db.schema import Neo4jSchemaManager  # noqa: E402
from cyber_attack_chain.tests.fakes import FakeNeo4j  # noqa: E402
from cyber_attack_chain.transformers import sepses_to_neo4j as writer_module  # noqa: E402
from cyber_attack_chain.transformers.elastic_to_sepses import ElasticToSEPSesTransformer  # noqa: E402
from cyber_attack_chain.transformers.sepses_to_neo4j import (  # noqa: E402
    INDEXED_TEXT_LIMIT,
    TEXT_LIMIT,
    SEPSesToNeo4jTransformer as Writer,
)

BASE = "https://w3id.org/sepses/vocab/event/log#"
KNOWN_NAMES = {v for k, v in vars(NodeLabel).items() if k.isupper()} | {v for k, v in vars(RelType).items() if k.isupper()}
INJECTION = "x'}) DETACH DELETE (n) // INJECTED"
# The statements that come first and clear what an earlier run left: the chain's evidence, its membership
# and techniques, and the links of its events to their resources.  Nothing is deleted after them.
RESETS = 3


# ----------------------------------------------------------------------------- helpers
def correlated_chain(hits, **config):
    config.setdefault("min_chain_size", 1)
    chains, _ = AttackChainCorrelator(CorrelationConfig(**config)).correlate(hits)
    assert len(chains) == 1, f"expected one chain, the correlator built {len(chains)}"
    return ElasticToSEPSesTransformer(BASE).transform_attack_chain(chains[0].to_bucket())


def chain_of(*hits, key="k1"):
    """A chain without correlator evidence: the alerts exactly as given."""
    bucket = {"key": key, "doc_count": len(hits), "alerts_in_chain": {"hits": {"hits": list(hits)}}}
    return ElasticToSEPSesTransformer(BASE).transform_attack_chain(bucket)


def find(statements, *fragments):
    return [(q, p) for q, p in statements if all(f in q for f in fragments)]


def rows(statements, *fragments):
    """The rows of the one statement that contains every fragment."""
    found = find(statements, *fragments)
    assert len(found) == 1, f"{len(found)} statements contain {fragments}"
    return found[0][1]["batch"]


def chain_node(statements):
    """The statement that merges the chain node (its position depends on how many statements reset the chain first)."""
    return find(statements, "MERGE (c:AttackChain")[0]


def short(uri):
    """``.../LogEvent/a1`` -> ``a1``; the last path segment of an entity URI."""
    return uri.rsplit("/", 1)[-1]


def storable(value):
    scalar = (bool, int, float, str)
    if isinstance(value, scalar):
        return not (isinstance(value, float) and not math.isfinite(value))
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, scalar) for item in value)
        and len({type(item) for item in value}) == 1
    )


def property_maps(statements):
    """Every map that becomes node properties: ``row.props`` of a batch and the chain's ``$props``."""
    for query, params in statements:
        if isinstance(params.get("props"), dict):
            yield query, params["props"]
        for row in params.get("batch", []):
            if isinstance(row.get("props"), dict):
                yield query, row["props"]


class StatementCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chain = correlated_chain(scenario())
        cls.statements = Writer.generate_chain_statements(cls.chain)


# ---------------------------------------------------------------------------- the shape
class Shape(StatementCase):
    def test_the_scenario_is_one_chain_with_both_kinds_of_evidence(self):
        self.assertEqual(self.chain.size, 4)
        reasons = {link.reason for link in self.chain.links}
        self.assertLessEqual({"lineage", "lateral"}, reasons)

    def test_every_statement_reads_or_merges_first(self):
        for query, _ in self.statements:
            self.assertRegex(query, r"^(UNWIND|MATCH|MERGE) ", query)

    def test_brackets_balance_and_no_text_literal_appears(self):
        pairs = {")": "(", "]": "[", "}": "{"}
        for query, _ in self.statements:
            stack = []
            for char in query:
                if char in "([{":
                    stack.append(char)
                elif char in pairs:
                    self.assertTrue(stack and stack.pop() == pairs[char], query)
            self.assertEqual(stack, [], query)
            self.assertNotIn(";", query)
            self.assertNotIn("'", query)  # values are parameters; a literal means data leaked in
            self.assertNotIn('"', query)
            self.assertNotIn("\n", query)

    def test_every_parameter_used_is_provided_and_every_one_provided_is_used(self):
        for query, params in self.statements:
            self.assertEqual(set(re.findall(r"\$(\w+)", query)), set(params), query)

    def test_every_field_a_query_reads_from_a_row_is_in_every_row(self):
        for query, params in self.statements:
            wanted = set(re.findall(r"\brow\.(\w+)", query))
            if not wanted:
                continue
            self.assertTrue(params["batch"], query)
            for row in params["batch"]:
                self.assertLessEqual(wanted, set(row), query)

    def test_a_statement_that_unwinds_a_batch_has_rows(self):
        for query, params in self.statements:
            if "UNWIND $batch" in query:
                self.assertTrue(params["batch"], query)

    def test_labels_and_relationship_types_come_from_the_constants(self):
        seen = set()
        for query, _ in self.statements:
            names = set(re.findall(r":([A-Za-z_]\w*)", query)) | set(re.findall(r"\|([A-Za-z_]\w*)", query))
            self.assertLessEqual(names, KNOWN_NAMES, query)
            seen |= names
        # the scenario exercises the whole vocabulary of writes
        for expected in (
            NodeLabel.HOST, NodeLabel.USER, NodeLabel.PROCESS, NodeLabel.FILE, NodeLabel.NETWORK_FLOW,
            NodeLabel.LOG_EVENT, NodeLabel.ATTACK_CHAIN, NodeLabel.TECHNIQUE, NodeLabel.TACTIC,
            RelType.HAS_HOST, RelType.HAS_PROCESS, RelType.HAS_USER, RelType.HAS_FILE, RelType.HAS_NETWORK_FLOW,
            RelType.PARENT_OF, RelType.USES_TTP, RelType.IN_TACTIC, RelType.SUBTECHNIQUE_OF,
            RelType.PRECEDES, RelType.CORRELATED_WITH, RelType.CONTAINS_EVENT,
        ):
            self.assertIn(expected, seen)

    def test_nodes_are_merged_on_their_id_and_nothing_is_created_blindly(self):
        for query, _ in self.statements:
            self.assertNotRegex(query, r"(?<!ON )\bCREATE\b")  # ON CREATE SET is how a stub avoids overwriting
            for pattern in re.findall(r"MERGE \((\w+:\w+)[^)]*\)", query):
                self.assertTrue(re.search(rf"MERGE \({re.escape(pattern)} \{{id: ", query), query)

    def test_only_the_chain_node_replaces_its_properties(self):
        replacing = [query for query, _ in self.statements if re.search(r"SET \w+ = ", query)]
        self.assertEqual(len(replacing), 1)
        self.assertIn("MERGE (c:AttackChain", replacing[0])

    def test_property_values_are_never_null_and_always_storable(self):
        checked = 0
        for query, props in property_maps(self.statements):
            for key, value in props.items():
                self.assertTrue(storable(value), (query, key, value))
                checked += 1
        self.assertGreater(checked, 20)

    def test_data_never_reaches_the_query_text(self):
        hit = alert(
            "evil", T0,
            source={
                "user": {"name": INJECTION},
                "process": process_fields("P'1", 1, INJECTION, command_line=INJECTION),
                "file": {"path": INJECTION, "name": INJECTION},
                "host": {"id": "id-h'1", "name": INJECTION},
                "kibana.alert.rule.name": INJECTION,
            },
        )
        statements = Writer.generate_chain_statements(chain_of(hit))
        for query, _ in statements:
            self.assertNotIn("INJECTED", query)
            self.assertNotIn("DETACH", query)
        self.assertIn("INJECTED", repr(statements))

    def test_generating_twice_gives_the_same_statements(self):
        self.assertEqual(Writer.generate_chain_statements(self.chain), self.statements)

    def test_the_order_of_the_events_in_the_chain_does_not_matter(self):
        shuffled = copy.deepcopy(self.chain)
        shuffled.log_events.reverse()
        self.assertEqual(Writer.generate_chain_statements(shuffled), self.statements)


# ------------------------------------------------------------------------ what is written
class Order(StatementCase):
    def index(self, *fragments):
        found = [i for i, (q, _) in enumerate(self.statements) if all(f in q for f in fragments)]
        self.assertEqual(len(found), 1, fragments)
        return found[0]

    def test_the_chain_is_reset_before_anything_is_attached_to_it(self):
        self.assertIn("PRECEDES|CORRELATED_WITH", self.statements[0][0])
        self.assertIn("CONTAINS_EVENT|USES_TTP", self.statements[1][0])
        self.assertIn("HAS_HOST|HAS_PROCESS", self.statements[2][0])
        for query, _ in self.statements[:RESETS]:
            self.assertTrue(query.rstrip().endswith("DELETE r"))
        for query, _ in self.statements[:2]:
            self.assertIn("{id: $chainId}", query)
        self.assertEqual(self.index("MERGE (c:AttackChain"), RESETS)

    def test_nothing_is_deleted_after_the_first_write(self):
        for position, (query, _) in enumerate(self.statements):
            self.assertEqual("DELETE" in query, position < RESETS, query)

    def test_evidence_is_deleted_through_the_chains_events_before_membership_is(self):
        # membership is how the evidence is found, so it must still exist when the evidence goes
        self.assertIn("-[:CONTAINS_EVENT]->(:LogEvent)", self.statements[0][0])
        self.assertIn("{chainId: $chainId}", self.statements[0][0])

    def test_every_node_a_statement_matches_was_merged_by_an_earlier_one(self):
        merged = set()
        for query, _ in self.statements[RESETS:]:  # the resets match what a previous run left
            for label in re.findall(r"MATCH \(\w*:(\w+) \{", query):
                self.assertIn(label, merged, query)
            merged |= set(re.findall(r"MERGE \(\w+:(\w+) \{id", query))

    def test_the_chain_node_comes_before_the_relationships_that_start_at_it(self):
        chain_node = self.index("MERGE (c:AttackChain")
        self.assertLess(chain_node, self.index("MATCH (s:AttackChain {id: $chainId})", "USES_TTP"))
        self.assertLess(chain_node, self.index("MERGE (c)-[r:CONTAINS_EVENT]->(e)"))

    def test_events_and_techniques_exist_before_the_ttp_links(self):
        uses = self.index("MATCH (s:LogEvent {id: row.sourceId})", "USES_TTP")
        self.assertLess(self.index("MERGE (e:LogEvent"), uses)
        self.assertLess(self.index("MERGE (t:Technique"), uses)
        self.assertLess(self.index("MERGE (ta:Tactic"), self.index("[:IN_TACTIC]"))

    def test_the_chain_relationships_come_last(self):
        tail = [q for q, _ in self.statements[-3:]]
        self.assertIn("MERGE (a)-[r:PRECEDES", tail[1])
        self.assertIn("MERGE (a)-[r:CORRELATED_WITH", tail[2])
        self.assertIn("MERGE (c)-[r:CONTAINS_EVENT]->(e)", tail[0])


class ChainNode(StatementCase):
    def statement(self):
        return find(self.statements, "MERGE (c:AttackChain")[0]

    def test_it_replaces_its_properties_so_nothing_stale_survives(self):
        query, params = self.statement()
        self.assertIn("SET c = $props", query)
        self.assertEqual(params["props"]["id"], self.chain.chain_id)
        self.assertEqual(params["chainId"], self.chain.chain_id)

    def test_timestamps_are_converted_by_the_database_and_storage_time_is_its_own(self):
        query, params = self.statement()
        self.assertIn("c.firstTimestamp = datetime($firstTimestamp)", query)
        self.assertIn("c.lastTimestamp = datetime($lastTimestamp)", query)
        self.assertIn("c.storedAt = datetime()", query)
        self.assertEqual(params["firstTimestamp"], "2026-10-01T10:00:00+00:00")
        self.assertEqual(params["lastTimestamp"], "2026-10-01T10:04:00+00:00")
        self.assertNotIn("firstTimestamp", params["props"])
        self.assertNotIn("storedAt", params["props"])

    def test_summary_properties(self):
        props = self.statement()[1]["props"]
        self.assertEqual((props["size"], props["totalSize"], props["truncated"]), (4, 4, False))
        self.assertEqual(props["method"], "entity_time")
        self.assertEqual(props["maxRiskScore"], 73)
        self.assertEqual(props["weakOnly"], False)
        self.assertGreaterEqual(props["strongLinks"], 2)
        self.assertGreaterEqual(props["lineageLinks"], 1)
        self.assertEqual(props["lateralLinks"], 1)
        self.assertEqual(sorted(props["hosts"]), sorted(self.chain.correlation["hosts"]))
        self.assertEqual(len(props["hosts"]), 2)
        self.assertEqual(sorted(props["users"]), ["alice", "bob"])
        self.assertEqual(props["tactics"], ["TA0001", "TA0002", "TA0008", "TA0003"])  # ids, one way of naming each

    def test_a_zero_and_a_false_are_kept(self):
        chain = chain_of(alert("z", T0, risk=0), alert("z2", T0 + minutes(1), risk=0))
        chain.correlation.update({"max_risk_score": 0, "weak_only": False, "strong_links": 0})
        props = chain_node(Writer.generate_chain_statements(chain))[1]["props"]
        self.assertEqual((props["maxRiskScore"], props["weakOnly"], props["strongLinks"]), (0, False, 0))

    def test_without_a_correlation_summary_the_risk_comes_from_the_events(self):
        chain = chain_of(alert("a", T0, risk=30), alert("b", T0 + minutes(1), risk=80))
        self.assertEqual(chain.correlation, {})
        props = chain_node(Writer.generate_chain_statements(chain))[1]["props"]
        self.assertEqual(props["maxRiskScore"], 80)
        for absent in ("method", "strongLinks", "weakOnly", "lineageLinks", "hosts", "tactics"):
            self.assertNotIn(absent, props)

    def test_a_capped_chain_is_marked_truncated(self):
        chain = chain_of(alert("a", T0), alert("b", T0 + minutes(1)))
        chain.total_size = 7
        props = chain_node(Writer.generate_chain_statements(chain))[1]["props"]
        self.assertEqual((props["size"], props["totalSize"], props["truncated"]), (2, 7, True))

    def test_list_values_with_empty_items_are_cleaned(self):
        chain = chain_of(alert("a", T0))
        chain.correlation["hosts"] = ["h1", None, "", 7]
        props = chain_node(Writer.generate_chain_statements(chain))[1]["props"]
        self.assertEqual(props["hosts"], ["h1", "7"])

    def test_the_heavy_parts_of_the_correlation_are_not_copied_onto_the_node(self):
        props = self.statement()[1]["props"]
        for heavy in ("links", "host_keys", "evidence"):
            self.assertNotIn(heavy, props)


class Resources(StatementCase):
    def test_each_entity_is_written_once(self):
        hosts = rows(self.statements, "MERGE (n:Host {id: row.id})")
        self.assertEqual(len(hosts), 2)
        self.assertEqual(len({row["id"] for row in hosts}), 2)
        self.assertEqual(sorted(row["props"]["hostname"] for row in hosts), ["h1", "h2"])
        users = rows(self.statements, "MERGE (n:User {id: row.id})")
        self.assertEqual(sorted(row["props"]["username"] for row in users), ["alice", "bob"])
        self.assertEqual(len(rows(self.statements, "MERGE (n:File {id: row.id})")), 1)
        self.assertEqual(len(rows(self.statements, "MERGE (n:NetworkFlow {id: row.id})")), 2)

    def test_properties_carry_values_but_not_identity_or_time(self):
        host = next(r for r in rows(self.statements, "MERGE (n:Host {id: row.id})") if r["props"]["hostname"] == "h1")
        self.assertEqual(host["props"]["hostId"], "id-h1")
        self.assertEqual(host["props"]["ip"], "10.0.0.1")
        self.assertEqual(host["props"]["ips"], ["10.0.0.1"])
        for _, params in self.statements:
            for row in params.get("batch", []):
                self.assertNotIn("id", row.get("props", {}))
                self.assertNotIn("timestamp", row.get("props", {}))

    def test_every_node_gets_the_shared_secondary_label(self):
        for label in ("Host", "User", "File", "NetworkFlow", "Process"):
            query = find(self.statements, f"MERGE (n:{label} {{id: row.id}}) SET")[0][0]
            self.assertIn("SET n:SEPSesResource, n += row.props", query)

    def test_file_and_flow_properties(self):
        file_row = rows(self.statements, "MERGE (n:File {id: row.id})")[0]["props"]
        self.assertEqual(file_row["path"], "C:\\Users\\alice\\evil.ps1")
        self.assertEqual(file_row["name"], "evil.ps1")
        self.assertEqual(file_row["hashSha256"], "ab" * 32)
        flows = {r["props"].get("dstIp") or r["props"].get("srcIp"): r["props"] for r in rows(self.statements, "MERGE (n:NetworkFlow")}
        self.assertEqual(flows["10.0.0.2"]["dstPort"], 445)
        self.assertEqual((flows["10.0.0.2"]["transport"], flows["10.0.0.2"]["protocol"]), ("tcp", "smb"))
        self.assertEqual(flows["10.0.0.1"]["srcPort"], 50123)

    def test_processes_are_written_with_their_parent_stubs(self):
        real = rows(self.statements, "MERGE (n:Process {id: row.id}) SET")
        self.assertEqual(sorted(r["props"]["name"] for r in real), ["cmd.exe", "net.exe", "powershell.exe", "svchost.exe"])
        stub = rows(self.statements, "MERGE (n:Process {id: row.id}) ON CREATE SET")
        self.assertEqual(len(stub), 1)  # PX; the other parents raised alerts of their own
        self.assertEqual(stub[0]["props"], {"entityId": "PX", "pid": 1, "name": "explorer.exe"})
        self.assertTrue(stub[0]["id"].endswith("/PX"))

    def test_a_stub_never_overwrites_a_node_that_is_already_described(self):
        query = find(self.statements, "ON CREATE SET")[0][0]
        self.assertIn("MERGE (n:Process {id: row.id}) ON CREATE SET n:SEPSesResource, n += row.props", query)
        self.assertEqual(query.count("SET"), 1)  # nothing sets properties outside ON CREATE

    def test_parent_links(self):
        edges = {(short(r["sourceId"]), short(r["targetId"])) for r in rows(self.statements, "MERGE (s)-[:PARENT_OF]->(t)")}
        self.assertEqual(edges, {("PX", "P1"), ("P1", "P2"), ("P2", "P3")})

    def test_process_nodes_do_not_repeat_the_parent_relationship_as_a_property(self):
        for row in rows(self.statements, "MERGE (n:Process {id: row.id}) SET"):
            self.assertNotIn("parentId", row["props"])
        self.assertEqual(
            {r["props"].get("parentEntityId") for r in rows(self.statements, "MERGE (n:Process {id: row.id}) SET")},
            {"PX", "P1", "P2", None},
        )

    def test_a_parent_that_alerted_is_not_written_as_a_stub(self):
        stub_ids = {short(r["id"]) for r in rows(self.statements, "ON CREATE SET")}
        self.assertEqual(stub_ids, {"PX"})

    def test_a_process_that_is_its_own_parent_gets_no_edge(self):
        hit = alert("loop", T0, source={"process": process_fields("P1", 1, "a.exe", parent="P1", parent_pid=1, parent_name="a.exe")})
        statements = Writer.generate_chain_statements(chain_of(hit))
        self.assertEqual(find(statements, "PARENT_OF"), [])
        self.assertEqual(find(statements, "ON CREATE SET"), [])

    def test_an_alert_without_resources_writes_only_what_it_has(self):
        hit = {"_id": "bare", "_source": {"@timestamp": "2026-10-01T10:00:00Z"}}
        statements = Writer.generate_chain_statements(chain_of(hit))
        text = " ".join(q for q, _ in statements[RESETS:])  # the resets name USES_TTP and every HAS_* link
        self.assertIn("MERGE (e:LogEvent", text)
        for absent in ("HAS_PROCESS", "HAS_FILE", "HAS_NETWORK_FLOW", "USES_TTP", "PARENT_OF", "MERGE (n:Process"):
            self.assertNotIn(absent, text)


class Events(StatementCase):
    def test_one_row_per_event_with_converted_times(self):
        query, params = find(self.statements, "MERGE (e:LogEvent")[0]
        self.assertIn("e.timestamp = datetime(row.timestamp)", query)
        self.assertIn("CASE WHEN row.alertTimestamp IS NULL THEN null ELSE datetime(row.alertTimestamp) END", query)
        self.assertIn("SET e:SEPSesLogEvent, e += row.props", query)
        self.assertEqual([short(r["id"]) for r in params["batch"]], ["a1", "a2", "a3", "a4"])
        self.assertEqual(params["batch"][1]["timestamp"], "2026-10-01T10:01:00+00:00")
        self.assertEqual(params["batch"][1]["alertTimestamp"], "2026-10-01T10:01:00+00:00")

    def test_event_properties(self):
        batch = rows(self.statements, "MERGE (e:LogEvent")
        first = batch[0]["props"]
        self.assertEqual(first["ruleName"], "rule-a1")
        self.assertEqual(first["riskScore"], 21)
        self.assertEqual(first["elasticUuid"], "a1")
        for row in batch:
            for relation in ("host", "user", "process", "file", "networkFlow", "ttps", "ancestors", "timestamp", "alertTimestamp", "id"):
                self.assertNotIn(relation, row["props"])

    def test_a_zero_risk_score_is_kept(self):
        batch = rows(self.statements, "MERGE (e:LogEvent")
        self.assertEqual(batch[3]["props"]["riskScore"], 0)

    def test_an_alert_time_that_is_unknown_is_sent_as_null_for_the_database_to_handle(self):
        chain = chain_of(alert("a", T0))
        chain.log_events[0].alert_timestamp = None
        batch = rows(Writer.generate_chain_statements(chain), "MERGE (e:LogEvent")
        self.assertIsNone(batch[0]["alertTimestamp"])

    def test_events_link_to_their_resources(self):
        expect = {"HAS_HOST": 4, "HAS_PROCESS": 4, "HAS_USER": 4, "HAS_FILE": 1, "HAS_NETWORK_FLOW": 2}
        for rel, count in expect.items():
            batch = rows(self.statements, f"MERGE (s)-[:{rel}]->(t)")
            self.assertEqual(len(batch), count, rel)
            self.assertTrue(all(short(r["sourceId"]) in {"a1", "a2", "a3", "a4"} for r in batch))

    def test_host_links_point_at_the_hosts_written_above(self):
        host_ids = {r["id"] for r in rows(self.statements, "MERGE (n:Host {id: row.id})")}
        batch = rows(self.statements, "MERGE (s)-[:HAS_HOST]->(t)")
        self.assertEqual({r["targetId"] for r in batch}, host_ids)

    def test_every_link_end_is_written_in_the_same_run(self):
        written = set()
        for query, params in self.statements:
            if re.search(r"MERGE \(\w+:\w+ \{id: row\.id\}\)", query):
                written |= {row["id"] for row in params["batch"]}
        for query, params in self.statements:
            for row in params.get("batch", []):
                for key in ("sourceId", "targetId", "eventId", "source", "target"):
                    if key in row:
                        self.assertIn(row[key], written, (query, key))


class MitreGraph(StatementCase):
    def test_tactics_are_written_under_their_attack_ids(self):
        batch = {r["id"]: r["props"] for r in rows(self.statements, "MERGE (ta:Tactic")}
        self.assertEqual(set(batch), {"TA0001", "TA0002", "TA0008", "TA0003"})
        self.assertEqual(batch["TA0002"], {"name": "Execution", "key": "execution", "rank": 3})
        self.assertEqual(batch["TA0003"]["name"], "Persistence")  # reported by name only

    def test_techniques_and_sub_techniques(self):
        batch = {r["id"]: r["props"] for r in rows(self.statements, "MERGE (t:Technique")}
        self.assertEqual(
            set(batch), {"T1566", "T1566.001", "T1059", "T1059.001", "T1021", "T1021.002", "T1547"}
        )
        self.assertEqual(batch["T1059"], {"name": "Command and Scripting Interpreter", "isSubtechnique": False})
        self.assertEqual(batch["T1059.001"], {"name": "PowerShell", "isSubtechnique": True})

    def test_sub_techniques_point_at_their_technique(self):
        edges = {(r["sourceId"], r["targetId"]) for r in rows(self.statements, "[:SUBTECHNIQUE_OF]")}
        self.assertEqual(edges, {("T1566.001", "T1566"), ("T1059.001", "T1059"), ("T1021.002", "T1021")})

    def test_techniques_belong_to_the_tactic_the_rule_reported(self):
        edges = {(r["sourceId"], r["targetId"]) for r in rows(self.statements, "[:IN_TACTIC]")}
        self.assertIn(("T1059", "TA0002"), edges)
        self.assertIn(("T1059.001", "TA0002"), edges)
        self.assertIn(("T1547", "TA0003"), edges)
        self.assertEqual(len(edges), 7)

    def test_events_use_the_techniques_of_their_rules(self):
        batch = rows(self.statements, "MATCH (s:LogEvent {id: row.sourceId})", "USES_TTP")
        by_event = {}
        for r in batch:
            by_event.setdefault(short(r["sourceId"]), {})[r["targetId"]] = r["tacticIds"]
        self.assertEqual(by_event["a2"], {"T1059": ["TA0002"], "T1059.001": ["TA0002"]})
        self.assertEqual(by_event["a4"], {"T1547": ["TA0003"]})
        self.assertEqual(len(batch), 7)

    def test_the_chain_uses_the_merged_techniques(self):
        query, params = find(self.statements, "MATCH (s:AttackChain {id: $chainId})", "USES_TTP")[0]
        self.assertEqual(params["chainId"], self.chain.chain_id)
        self.assertEqual({r["targetId"] for r in params["batch"]}, {"T1566", "T1566.001", "T1059", "T1059.001", "T1021", "T1021.002", "T1547"})
        self.assertIn("SET r.tacticIds = row.tacticIds", query)

    def test_every_spelling_of_a_tactic_lands_on_one_node(self):
        hits = [
            alert("a", T0, source={"kibana.alert.rule.threat": [threat("TA0005", "Defense Evasion", ("T1070", "Indicator Removal"))]}),
            alert("b", T0 + minutes(1), source={"kibana.alert.rule.threat": [threat("", "defense_evasion", ("T1562", "Impair Defenses"))]}),
            alert("c", T0 + minutes(2), source={"kibana.alert.rule.threat": [threat("TA0005", "", ("T1027", "Obfuscated Files"))]}),
        ]
        statements = Writer.generate_chain_statements(chain_of(*hits))
        tactics = {r["id"]: r["props"] for r in rows(statements, "MERGE (ta:Tactic")}
        self.assertEqual(tactics, {"TA0005": {"name": "Defense Evasion", "key": "defense-evasion", "rank": 6}})
        self.assertEqual({r["targetId"] for r in rows(statements, "[:IN_TACTIC]")}, {"TA0005"})

    def test_command_and_control_is_named_the_way_attack_names_it(self):
        hit = alert("a", T0, source={"kibana.alert.rule.threat": [threat("TA0011", "", ("T1071", "Application Layer Protocol"))]})
        tactics = rows(Writer.generate_chain_statements(chain_of(hit)), "MERGE (ta:Tactic")
        self.assertEqual(tactics[0]["props"]["name"], "Command and Control")

    def test_an_unknown_tactic_keeps_what_the_rule_gave(self):
        hit = alert("a", T0, source={"kibana.alert.rule.threat": [threat("TA9999", "Custom Tactic", ("T1999", "Thing"))]})
        tactics = rows(Writer.generate_chain_statements(chain_of(hit)), "MERGE (ta:Tactic")
        self.assertEqual(tactics, [{"id": "TA9999", "props": {"name": "Custom Tactic"}}])

    def test_a_technique_without_a_tactic_has_no_tactic_link(self):
        hit = alert("a", T0, source={"kibana.alert.rule.threat": [threat("", "", ("T1055", "Process Injection"))]})
        statements = Writer.generate_chain_statements(chain_of(hit))
        self.assertEqual(find(statements, "MERGE (ta:Tactic"), [])
        self.assertEqual(find(statements, "[:IN_TACTIC]"), [])
        use = rows(statements, "MATCH (s:LogEvent {id: row.sourceId})", "USES_TTP")
        self.assertEqual(use[0]["tacticIds"], [])

    def test_a_technique_reported_under_two_tactics_keeps_both(self):
        hits = [
            alert("a", T0, source={"kibana.alert.rule.threat": [
                threat("TA0003", "Persistence", ("T1078", "Valid Accounts")),
                threat("TA0004", "Privilege Escalation", ("T1078", "Valid Accounts")),
            ]}),
        ]
        statements = Writer.generate_chain_statements(chain_of(*hits))
        use = rows(statements, "MATCH (s:LogEvent {id: row.sourceId})", "USES_TTP")
        self.assertEqual(use[0]["tacticIds"], ["TA0003", "TA0004"])
        self.assertEqual({(r["sourceId"], r["targetId"]) for r in rows(statements, "[:IN_TACTIC]")}, {("T1078", "TA0003"), ("T1078", "TA0004")})
        self.assertEqual(len(rows(statements, "MERGE (t:Technique")), 1)

    def test_a_technique_without_a_name_is_stored_under_its_id(self):
        hit = alert("a", T0, source={"kibana.alert.rule.threat": [threat("TA0002", "Execution", ("T1059", ""))]})
        batch = rows(Writer.generate_chain_statements(chain_of(hit)), "MERGE (t:Technique")
        self.assertEqual(batch, [{"id": "T1059", "props": {"name": "T1059", "isSubtechnique": False}}])  # the id stands in


class ChainRelationships(StatementCase):
    def test_membership_has_the_chronological_position(self):
        batch = rows(self.statements, "MERGE (c)-[r:CONTAINS_EVENT]->(e)")
        self.assertEqual([(short(r["eventId"]), r["position"]) for r in batch], [("a1", 0), ("a2", 1), ("a3", 2), ("a4", 3)])
        params = find(self.statements, "MERGE (c)-[r:CONTAINS_EVENT]->(e)")[0][1]
        self.assertEqual(params["chainId"], self.chain.chain_id)

    def test_precedes_joins_consecutive_events(self):
        batch = rows(self.statements, "MERGE (a)-[r:PRECEDES")
        self.assertEqual(
            [(short(r["source"]), short(r["target"]), r["step"]) for r in batch],
            [("a1", "a2", 0), ("a2", "a3", 1), ("a3", "a4", 2)],
        )

    def test_both_chain_scoped_relationships_carry_the_chain_id_in_their_identity(self):
        for fragment in ("MERGE (a)-[r:PRECEDES {chainId: $chainId}]->(b)", "MERGE (a)-[r:CORRELATED_WITH {chainId: $chainId, reason: row.reason}]->(b)"):
            params = find(self.statements, fragment)[0][1]
            self.assertEqual(params["chainId"], self.chain.chain_id)

    def test_correlation_is_the_evidence_the_correlator_found(self):
        batch = rows(self.statements, "MERGE (a)-[r:CORRELATED_WITH")
        self.assertEqual(len(batch), len(self.chain.links))
        self.assertEqual({(short(r["source"]), short(r["target"]), r["reason"]) for r in batch},
                         {(short(link.source), short(link.target), link.reason) for link in self.chain.links})
        for r in batch:
            self.assertEqual(r["strength"], "weak" if r["reason"] == "host_session" else "strong")
        self.assertIn(("a3", "a4", "lateral"), {(short(r["source"]), short(r["target"]), r["reason"]) for r in batch})

    def test_evidence_always_points_from_the_earlier_event_to_the_later(self):
        position = {e.id: i for i, e in enumerate(sorted(self.chain.log_events, key=lambda e: (e.timestamp, e.id)))}
        for r in rows(self.statements, "MERGE (a)-[r:CORRELATED_WITH"):
            self.assertLess(position[r["source"]], position[r["target"]])

    def test_a_link_to_an_event_that_is_not_in_the_chain_is_left_out(self):
        chain = copy.deepcopy(self.chain)
        chain.log_events = [e for e in chain.log_events if short(e.id) != "a4"]
        chain.size = len(chain.log_events)
        batch = rows(Writer.generate_chain_statements(chain), "MERGE (a)-[r:CORRELATED_WITH")
        for r in batch:
            self.assertNotEqual(short(r["target"]), "a4")
        self.assertLess(len(batch), len(self.chain.links))

    def test_a_single_event_chain_has_membership_but_no_order_or_evidence(self):
        statements = Writer.generate_chain_statements(chain_of(alert("only", T0)))
        self.assertEqual(len(rows(statements, "MERGE (c)-[r:CONTAINS_EVENT]->(e)")), 1)
        self.assertEqual(find(statements, "PRECEDES", "MERGE (a)"), [])
        self.assertEqual(find(statements, "MERGE (a)-[r:CORRELATED_WITH"), [])

    def test_events_with_the_same_time_are_ordered_by_id(self):
        statements = Writer.generate_chain_statements(chain_of(alert("b", T0), alert("a", T0), alert("c", T0)))
        batch = rows(statements, "MERGE (c)-[r:CONTAINS_EVENT]->(e)")
        self.assertEqual([short(r["eventId"]) for r in batch], ["a", "b", "c"])

    def test_activity_time_orders_the_events_not_alert_time(self):
        late_alert_early_activity = alert("x", T0 + minutes(30), source={"kibana.alert.original_time": "2026-10-01T09:00:00Z"})
        early_alert_late_activity = alert("y", T0, source={"kibana.alert.original_time": "2026-10-01T11:00:00Z"})
        statements = Writer.generate_chain_statements(chain_of(early_alert_late_activity, late_alert_early_activity))
        batch = rows(statements, "MERGE (c)-[r:CONTAINS_EVENT]->(e)")
        self.assertEqual([short(r["eventId"]) for r in batch], ["x", "y"])

    def test_reset_statements_only_touch_this_chain(self):
        for query, params in self.statements[:2]:
            self.assertEqual(params, {"chainId": self.chain.chain_id})
            self.assertEqual(len(re.findall(r"\bMATCH\b", query)), 1)
            self.assertIn("(:AttackChain {id: $chainId})", query)
        query, params = self.statements[2]  # the events' own links are found by the ids of this chain's events
        self.assertEqual(set(params), {"ids"})
        self.assertEqual(len(re.findall(r"\bMATCH\b", query)), 1)


class Reset(StatementCase):
    """What a run removes before it writes anything: links an earlier run left, and never a node."""

    def deleted(self):
        query, params = self.statements[RESETS - 1]
        return query, params, re.search(r"\[r:([A-Z_|]+)\]", query).group(1).split("|")

    def test_an_event_does_not_keep_a_link_to_a_resource_it_no_longer_has(self):
        query, _, deleted = self.deleted()
        written = re.findall(r"MERGE \(s\)-\[:(HAS_\w+)\]->\(t\)", " ".join(q for q, _ in self.statements))
        self.assertEqual(len(written), 5)
        self.assertEqual(sorted(deleted), sorted(written))  # every kind of link the events get, and no other kind
        self.assertIn("(:LogEvent {id: eventId})", query)
        self.assertTrue(query.startswith("UNWIND $ids AS eventId MATCH "))

    def test_it_looks_at_the_events_of_this_chain_and_no_others(self):
        _, params, _ = self.deleted()
        self.assertEqual(set(params), {"ids"})
        self.assertEqual(len(params["ids"]), 4)
        self.assertEqual(sorted(params["ids"]), sorted(event.id for event in self.chain.log_events))

    def test_it_deletes_relationships_and_never_nodes(self):
        for query, _ in self.statements[:RESETS]:
            self.assertTrue(query.endswith(" DELETE r"), query)
            self.assertNotIn("DETACH", query)


class Limits(unittest.TestCase):
    def test_long_text_is_cut_to_what_neo4j_can_store_and_index(self):
        hit = alert(
            "long", T0,
            source={
                "process": process_fields("P1", 1, "p.exe", command_line="x" * (TEXT_LIMIT + 500)),
                "file": {"path": "C:\\" + "d" * 3000, "name": "n" * 3000},
            },
        )
        statements = Writer.generate_chain_statements(chain_of(hit))
        proc = rows(statements, "MERGE (n:Process {id: row.id}) SET")[0]["props"]
        self.assertEqual(len(proc["commandLine"]), TEXT_LIMIT)  # not indexed
        file_props = rows(statements, "MERGE (n:File {id: row.id})")[0]["props"]
        self.assertEqual(len(file_props["path"]), INDEXED_TEXT_LIMIT)  # indexed
        self.assertEqual(len(file_props["name"]), INDEXED_TEXT_LIMIT)

    def test_technique_and_tactic_text_is_cut_to_what_an_index_takes_wherever_it_is_used(self):
        tactic, technique, sub = "A" * 3000, "T" * 3000, "S" * 3000
        entry = threat(tactic, "x" * 3000, (technique, "y" * 3000, [(sub, "z" * 3000)]))
        statements = Writer.generate_chain_statements(chain_of(alert("a", T0, source={"kibana.alert.rule.threat": [entry]})))
        tactic_id, technique_id, sub_id = (text[:INDEXED_TEXT_LIMIT] for text in (tactic, technique, sub))
        tactics = rows(statements, "MERGE (ta:Tactic")
        self.assertEqual([r["id"] for r in tactics], [tactic_id])
        self.assertEqual(len(tactics[0]["props"]["name"]), INDEXED_TEXT_LIMIT)
        techniques = {r["id"]: r["props"] for r in rows(statements, "MERGE (t:Technique")}
        self.assertEqual(set(techniques), {technique_id, sub_id})
        for props in techniques.values():
            self.assertEqual(len(props["name"]), INDEXED_TEXT_LIMIT)
        # every link names its ends by the cut ids: with the full text it would match no node and write nothing
        self.assertEqual({(r["sourceId"], r["targetId"]) for r in rows(statements, "[:SUBTECHNIQUE_OF]")}, {(sub_id, technique_id)})
        self.assertEqual(
            {(r["sourceId"], r["targetId"]) for r in rows(statements, "[:IN_TACTIC]")},
            {(technique_id, tactic_id), (sub_id, tactic_id)},
        )
        for query in ("MATCH (s:LogEvent {id: row.sourceId})", "MATCH (s:AttackChain {id: $chainId})"):
            used = rows(statements, query, "USES_TTP")
            self.assertEqual({r["targetId"] for r in used}, {technique_id, sub_id})
            self.assertEqual([r["tacticIds"] for r in used], [[tactic_id], [tactic_id]])

    def test_text_within_the_limit_is_untouched(self):
        hit = alert("short", T0, source={"process": process_fields("P1", 1, "p.exe", command_line="cmd /c dir")})
        proc = rows(Writer.generate_chain_statements(chain_of(hit)), "MERGE (n:Process {id: row.id}) SET")[0]["props"]
        self.assertEqual(proc["commandLine"], "cmd /c dir")

    def test_the_properties_held_to_the_index_limit_are_the_ones_the_schema_indexes(self):
        self.assertEqual(writer_module._INDEXED_PROPERTIES, {prop for _, prop, _ in Neo4jSchemaManager.INDEXES})

    def test_a_chain_without_an_id_or_events_is_refused(self):
        with self.assertRaisesRegex(ValueError, "chain_id"):
            Writer.generate_chain_statements(AttackChain(chain_id="", log_events=chain_of(alert("a", T0)).log_events))
        with self.assertRaisesRegex(ValueError, "no events"):
            Writer.generate_chain_statements(AttackChain(chain_id="chain-x"))

    def test_the_transformer_can_also_be_used_through_an_instance(self):
        chain = chain_of(alert("a", T0))
        self.assertEqual(Writer().generate_chain_statements(chain), Writer.generate_chain_statements(chain))


# ------------------------------------------------------------------------- with a driver
class Storing(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fake = FakeNeo4j()
        self.client = Neo4jClient(self.fake, database=None, write_retries=0)
        self.statements = Writer.generate_chain_statements(correlated_chain(scenario()))

    async def test_all_statements_run_in_one_transaction_in_order(self):
        await self.client.execute_write_batch(self.statements)
        self.assertEqual(len(self.fake.transactions), 1)
        transaction = self.fake.transactions[0]
        self.assertTrue(transaction.committed)
        self.assertEqual(transaction.kind, "write")
        self.assertEqual(transaction.statements, self.statements)

    async def test_a_failure_halfway_leaves_nothing_committed(self):
        self.fake.fail_statement("MERGE (a)-[r:PRECEDES", ClientError("boom"))
        with self.assertRaises(ClientError):
            await self.client.execute_write_batch(self.statements)
        self.assertEqual(self.fake.committed, [])
        ran = [q for q, _ in self.fake.transactions[0].statements]
        self.assertEqual(ran, [q for q, _ in self.statements][: len(ran)])
        self.assertIn("PRECEDES", ran[-1])

    async def test_a_chain_grown_by_one_event_resets_and_rewrites_the_same_chain_id(self):
        grown = scenario() + [alert("a5", T0 + minutes(5), host="h2", user="bob", source={"process": process_fields("Q2", 100, "cmd.exe")})]
        before = Writer.generate_chain_statements(correlated_chain(scenario()))
        after = Writer.generate_chain_statements(correlated_chain(grown))
        self.assertEqual(before[:2], after[:2])  # same chain: same reset
        self.assertEqual((len(before[2][1]["ids"]), len(after[2][1]["ids"])), (4, 5))  # the events' links are cleared too
        self.assertEqual(len(rows(after, "MERGE (c)-[r:CONTAINS_EVENT]->(e)")), 5)


if __name__ == "__main__":
    unittest.main()
