"""Tests for ``services/graph_service.py``: reading chains back out of Neo4j."""
import itertools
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
from cyber_attack_chain.services import graph_service  # noqa: E402
from cyber_attack_chain.services.graph_service import GraphQueryService  # noqa: E402
from cyber_attack_chain.tests.factories import GRAPH_HEADER as HEADER, graph_event as event  # noqa: E402
from cyber_attack_chain.tests.fakes import GRAPH_MARKERS, FakeNeo4j, schema_rows  # noqa: E402

KNOWN_NAMES = {v for k, v in vars(NodeLabel).items() if k.isupper()} | {v for k, v in vars(RelType).items() if k.isupper()}

class ServiceCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fake = FakeNeo4j()
        self.service = GraphQueryService(Neo4jClient(self.fake, database=None, write_retries=0))

    def serve_chain(self, header=(HEADER,), events=(), links=(), techniques=()):
        self.fake.respond("MATCH (c:AttackChain {id: $chainId}) RETURN", list(header))
        self.fake.respond("collect(DISTINCT", list(events))
        self.fake.respond("CORRELATED_WITH", list(links))
        self.fake.respond("RETURN t.id AS id", list(techniques))


class Queries(unittest.TestCase):
    QUERIES = {
        "LIST_CHAINS": {"limit", "minSize", "minRisk", "skip"},
        "CHAIN_HEADER": {"chainId"},
        "CHAIN_EVENTS": {"chainId"},
        "CHAIN_LINKS": {"chainId"},
        "CHAIN_TECHNIQUES": {"chainId"},
        "GRAPH_EVENTS": {"chainId"},
        "GRAPH_RESOURCES": {"chainId"},
        "GRAPH_PARENTS": {"chainId"},
        "GRAPH_EVENT_TECHNIQUES": {"chainId"},
        "GRAPH_TECHNIQUES": {"chainId"},
        "GRAPH_SEQUENCE": {"chainId"},
    }

    def test_each_query_takes_exactly_the_parameters_it_is_given(self):
        for name, expected in self.QUERIES.items():
            self.assertEqual(set(re.findall(r"\$(\w+)", getattr(graph_service, name))), expected, name)

    def test_labels_and_relationship_types_come_from_the_constants_and_no_literal_appears(self):
        for name in self.QUERIES:
            query = getattr(graph_service, name)
            self.assertLessEqual(set(re.findall(r":([A-Za-z_]\w*)", query)), KNOWN_NAMES, name)
            self.assertNotIn("'", query)
            self.assertNotIn('"', query)

    def test_they_only_read(self):
        for name in self.QUERIES:
            self.assertNotRegex(getattr(graph_service, name), r"\b(CREATE|MERGE|SET|DELETE|REMOVE|DROP)\b", name)

    def test_datetimes_are_returned_as_text(self):
        for name in ("LIST_CHAINS", "CHAIN_HEADER"):
            query = getattr(graph_service, name)
            self.assertIn("toString(c.firstTimestamp)", query)
            self.assertIn("toString(c.lastTimestamp)", query)
        self.assertIn("toString(e.timestamp)", graph_service.CHAIN_EVENTS)
        self.assertIn("toString(e.timestamp)", graph_service.GRAPH_EVENTS)

    def test_the_header_says_when_the_chain_was_stored_last(self):
        # a rewrite of the chain changes it, which is how a read that overlapped a rewrite is noticed
        for name in ("LIST_CHAINS", "CHAIN_HEADER"):
            self.assertIn("toString(c.storedAt) AS storedAt", getattr(graph_service, name))

    def test_a_techniques_tactics_are_the_ones_the_chains_events_reported(self):
        query = graph_service.GRAPH_TECHNIQUES
        self.assertIn("-[x:USES_TTP]->(t:Technique)", query)
        # the condition belongs to the OPTIONAL MATCH: a technique without a reported tactic must stay in the result
        self.assertIn("OPTIONAL MATCH (t)-[:IN_TACTIC]->(ta:Tactic) WHERE ta.id IN x.tacticIds", query)

    def test_the_evidence_query_is_anchored_on_the_chain(self):
        self.assertIn("(:AttackChain {id: $chainId})-[:CONTAINS_EVENT]->(a:LogEvent)", graph_service.CHAIN_LINKS)

    def test_every_export_query_is_anchored_on_the_chain(self):
        for name in self.QUERIES:
            if name.startswith("GRAPH_"):
                self.assertRegex(getattr(graph_service, name), r"MATCH \(:AttackChain \{id: \$chainId\}\)-\[\w*:CONTAINS_EVENT\]->", name)

    def test_the_export_queries_return_flags_and_counts_not_the_text_of_a_resource(self):
        for name in self.QUERIES:
            if not name.startswith("GRAPH_"):
                continue
            query = getattr(graph_service, name)
            # a property that holds text may only be asked whether it exists ...
            self.assertEqual(re.findall(r"\b\w+\.(?:commandLine|path|domain|hashSha256)\b(?! IS NOT NULL)", query), [], name)
            # ... the list of a host's addresses only how long it is ...
            self.assertNotIn("n.ips", query.replace("n.ips IS NULL", "").replace("size(n.ips)", ""), name)
            # ... and the names of hosts, users, rules and processes are not read at all
            for text_property in ("hostname", "username", "ruleName", ".name", "executable", "srcIp", "dstIp"):
                self.assertNotIn(text_property, query, name)

    def test_the_export_queries_are_run_in_the_order_the_names_say(self):
        self.assertEqual(
            [name for name, _ in graph_service.GRAPH_QUERIES],
            ["chain", "events", "resources", "parents", "eventTechniques", "techniques", "sequence"],
        )
        self.assertIs(graph_service.GRAPH_QUERIES[0][1], graph_service.CHAIN_HEADER)


class Listing(ServiceCase):
    async def test_values_travel_as_parameters(self):
        self.fake.respond("ORDER BY c.lastTimestamp DESC", [HEADER])
        rows = await self.service.list_chains(limit=5, min_size=2, min_risk=40, skip=10)
        self.assertEqual(rows, [HEADER])
        query, params = self.fake.statements[0]
        self.assertEqual(params, {"limit": 5, "minSize": 2, "minRisk": 40, "skip": 10})
        self.assertIn("SKIP $skip LIMIT $limit", query)
        self.assertEqual(self.fake.transactions[0].kind, "read")

    async def test_the_defaults(self):
        await self.service.list_chains()
        self.assertEqual(self.fake.statements[0][1], {"limit": 20, "minSize": 1, "minRisk": 0, "skip": 0})

    async def test_a_limit_outside_the_bounds_is_refused_before_any_query(self):
        for bad in (0, -1, 1001):
            with self.assertRaises(ValueError):
                await self.service.list_chains(limit=bad)
        self.assertEqual(self.fake.statements, [])

    async def test_a_negative_skip_is_refused_before_any_query(self):
        with self.assertRaises(ValueError):
            await self.service.list_chains(skip=-1)
        self.assertEqual(self.fake.statements, [])


class OneChain(ServiceCase):
    async def test_an_unknown_chain_is_none_and_costs_one_query(self):
        self.serve_chain(header=())
        self.assertIsNone(await self.service.get_chain("chain-missing"))
        self.assertEqual(len(self.fake.statements), 1)
        self.assertEqual(self.fake.statements[0][1], {"chainId": "chain-missing"})

    async def test_the_chain_is_assembled_from_four_reads(self):
        links = [{"source": "ev-0", "target": "ev-1", "reason": "lineage", "strength": "strong"}]
        techniques = [{"id": "T1059", "name": "Command and Scripting Interpreter", "isSubtechnique": False, "tacticIds": ["TA0002"]}]
        self.serve_chain(events=[event(0), event(1)], links=links, techniques=techniques)
        chain = await self.service.get_chain("chain-abc")
        self.assertEqual(len(self.fake.statements), 4)
        self.assertTrue(all(params == {"chainId": "chain-abc"} for _, params in self.fake.statements))
        for key, value in HEADER.items():
            self.assertEqual(chain[key], value)
        self.assertEqual([e["position"] for e in chain["events"]], [0, 1])
        self.assertEqual(chain["links"], links)
        self.assertEqual(chain["techniques"], techniques)

    async def test_an_event_is_shown_under_its_first_technique_that_is_not_a_sub_technique(self):
        ttps = [
            {"id": "T1059.001", "name": "PowerShell", "isSubtechnique": True, "tacticIds": ["TA0002"]},
            {"id": "T1059", "name": "Command and Scripting Interpreter", "isSubtechnique": False, "tacticIds": ["TA0002", "TA0011"]},
        ]
        self.serve_chain(events=[event(0, ttps=ttps)])
        shown = (await self.service.get_chain("chain-abc"))["events"][0]
        self.assertEqual(shown["technique"], "Command and Scripting Interpreter")
        self.assertEqual(shown["tactic"], "Execution")
        self.assertEqual([t["id"] for t in shown["ttps"]], ["T1059", "T1059.001"])

    async def test_a_tactic_is_named_the_way_attack_names_it(self):
        ttps = [{"id": "T1071", "name": "Application Layer Protocol", "isSubtechnique": False, "tacticIds": ["TA0011"]}]
        self.serve_chain(events=[event(0, ttps=ttps)])
        self.assertEqual((await self.service.get_chain("c"))["events"][0]["tactic"], "Command and Control")

    async def test_an_event_without_techniques_has_none_to_show(self):
        self.serve_chain(events=[event(0)])
        shown = (await self.service.get_chain("chain-abc"))["events"][0]
        self.assertEqual((shown["technique"], shown["tactic"], shown["ttps"]), (None, None, []))

    async def test_a_technique_without_a_tactic_shows_no_tactic(self):
        ttps = [{"id": "T1055", "name": "Process Injection", "isSubtechnique": False, "tacticIds": []}]
        self.serve_chain(events=[event(0, ttps=ttps)])
        shown = (await self.service.get_chain("chain-abc"))["events"][0]
        self.assertEqual((shown["technique"], shown["tactic"]), ("Process Injection", None))

    async def test_a_technique_without_a_name_shows_its_id(self):
        ttps = [{"id": "T1055", "name": None, "isSubtechnique": False, "tacticIds": None}]
        self.serve_chain(events=[event(0, ttps=ttps)])
        self.assertEqual((await self.service.get_chain("c"))["events"][0]["technique"], "T1055")

    async def test_the_chain_id_is_never_part_of_the_query_text(self):
        self.serve_chain(events=[event(0)])
        hostile = "x'}) DETACH DELETE (n) //"
        await self.service.get_chain(hostile)
        for query, params in self.fake.statements:
            self.assertNotIn("DETACH", query)
            self.assertEqual(params["chainId"], hostile)

    async def test_a_database_error_is_not_swallowed(self):
        self.fake.fail_statement("RETURN c.id AS chainId", ClientError("boom"))
        with self.assertRaises(ClientError):
            await self.service.get_chain("chain-abc")


class ChainGraph(ServiceCase):
    MARKERS = GRAPH_MARKERS

    def serve_graph(self, **rows):
        for name, marker in self.MARKERS.items():
            self.fake.respond(marker, list(rows.get(name, [HEADER] if name == "chain" else [])))

    def test_the_markers_find_exactly_their_own_query(self):
        for name, query in graph_service.GRAPH_QUERIES:
            matching = [other for other, marker in self.MARKERS.items() if marker in query]
            self.assertEqual(matching, [name], name)

    async def test_everything_is_read_in_one_read_transaction(self):
        self.serve_graph()
        await self.service.get_chain_graph("chain-abc")
        self.assertEqual([t.kind for t in self.fake.transactions], ["read"])
        self.assertEqual(len(self.fake.statements), len(graph_service.GRAPH_QUERIES) + 1)
        self.assertTrue(all(params == {"chainId": "chain-abc"} for _, params in self.fake.statements))
        # the read ends with the header again: has the chain been stored again meanwhile?
        self.assertEqual(self.fake.statements[-1][0], graph_service.CHAIN_HEADER)
        self.assertEqual([query for query, _ in self.fake.statements][:-1], [query for _, query in graph_service.GRAPH_QUERIES])

    def serve_headers(self, *answers):
        """Answer each read of the header with the next of ``answers`` (the last one repeats); all other queries get no rows."""
        calls = []

        def answer(query, params):
            calls.append(params)
            return [dict(row) for row in answers[min(len(calls), len(answers)) - 1]]

        self.fake.respond(GRAPH_MARKERS["chain"], answer)
        for name, marker in self.MARKERS.items():
            if name != "chain":
                self.fake.respond(marker, [])
        return calls

    async def test_a_chain_stored_again_during_the_read_is_read_again(self):
        stored_later = {**HEADER, "storedAt": "2026-10-01T12:00:00Z"}
        calls = self.serve_headers([HEADER], [stored_later])  # the first read starts before the rewrite, ends after it
        graph = await self.service.get_chain_graph("chain-abc")
        self.assertEqual(graph["chain"], stored_later)  # what the second read found, not the old state
        self.assertEqual([t.kind for t in self.fake.transactions], ["read", "read"])
        self.assertEqual(len(calls), 4)  # the header is read twice per attempt: first and last

    async def test_any_difference_in_the_header_counts(self):
        grown = {**HEADER, "size": HEADER["size"] + 1}
        self.serve_headers([HEADER], [grown])
        self.assertEqual((await self.service.get_chain_graph("chain-abc"))["chain"], grown)
        self.assertEqual(len(self.fake.transactions), 2)

    async def test_a_chain_that_changes_on_every_try_is_reported_and_not_returned(self):
        counter = itertools.count()
        self.fake.respond(GRAPH_MARKERS["chain"], lambda query, params: [{**HEADER, "storedAt": str(next(counter))}])
        with self.assertRaisesRegex(graph_service.GraphChanged, "chain-abc"):
            await self.service.get_chain_graph("chain-abc")
        self.assertEqual(len(self.fake.transactions), graph_service.READ_ATTEMPTS)
        self.assertEqual(graph_service.READ_ATTEMPTS, 2)

    async def test_a_chain_that_is_gone_at_the_end_is_read_again_and_then_missing(self):
        self.serve_headers([HEADER], [])
        self.assertIsNone(await self.service.get_chain_graph("chain-abc"))
        self.assertEqual(len(self.fake.transactions), 2)

    async def test_a_closing_header_with_two_rows_is_not_a_match(self):
        self.serve_headers([HEADER], [HEADER, HEADER])
        with self.assertRaises(graph_service.GraphChanged):
            await self.service.get_chain_graph("chain-abc")

    async def test_each_answer_is_filed_under_the_name_of_its_query(self):
        rows = {name: [{"marker": name}] for name in self.MARKERS if name != "chain"}
        self.serve_graph(chain=[HEADER], **rows)
        graph = await self.service.get_chain_graph("chain-abc")
        self.assertEqual(graph["chain"], HEADER)
        for name in rows:
            self.assertEqual(graph[name], [{"marker": name}], name)
        self.assertEqual(set(graph), set(self.MARKERS))

    async def test_an_unknown_chain_is_none(self):
        self.serve_graph(chain=[])
        self.assertIsNone(await self.service.get_chain_graph("chain-missing"))

    async def test_the_chain_id_is_never_part_of_the_query_text(self):
        self.serve_graph()
        hostile = "x'}) DETACH DELETE (n) //"
        await self.service.get_chain_graph(hostile)
        for query, params in self.fake.statements:
            self.assertNotIn("DETACH", query)
            self.assertEqual(params, {"chainId": hostile})

    async def test_a_database_error_is_not_swallowed(self):
        self.serve_graph()
        self.fake.fail_statement("r.step AS step", ClientError("boom"))
        with self.assertLogs("cyber_attack_chain.clients.neo4j_client", "ERROR"):
            with self.assertRaises(ClientError):
                await self.service.get_chain_graph("chain-abc")


class Sample(ServiceCase):
    async def test_no_chain_is_an_empty_dict(self):
        self.assertEqual(await self.service.get_sample_chain(), {})

    async def test_the_newest_big_enough_chain_is_returned_in_full(self):
        self.fake.respond("ORDER BY c.lastTimestamp DESC", [HEADER])
        self.serve_chain(events=[event(0), event(1)])
        chain = await self.service.get_sample_chain(min_size=3)
        self.assertEqual(self.fake.statements[0][1], {"limit": 1, "minSize": 3, "minRisk": 0, "skip": 0})
        self.assertEqual(chain["chainId"], "chain-abc")
        self.assertEqual(len(chain["events"]), 2)

    async def test_a_chain_that_vanishes_between_the_two_reads_is_an_empty_dict(self):
        self.fake.respond("ORDER BY c.lastTimestamp DESC", [HEADER])
        self.serve_chain(header=())
        self.assertEqual(await self.service.get_sample_chain(), {})


class Counts(ServiceCase):
    async def test_one_count_per_label(self):
        wanted = {label: i + 1 for i, label in enumerate(graph_service.COUNTED_LABELS)}

        def answer(query, params):
            label = re.search(r"MATCH \(n:(\w+)\)", query).group(1)
            return [{"count": wanted[label]}]

        self.fake.respond("count(n) AS count", answer)
        counts = await self.service.graph_counts()
        self.assertEqual(counts, wanted)
        self.assertEqual(len(self.fake.statements), len(graph_service.COUNTED_LABELS))

    async def test_an_empty_graph_counts_zero(self):
        self.fake.respond("count(n) AS count", [])
        self.assertEqual(set((await self.service.graph_counts()).values()), {0})

    def test_every_label_is_a_known_node_label(self):
        self.assertLessEqual(set(graph_service.COUNTED_LABELS), KNOWN_NAMES)

    def test_every_graph_entity_is_counted(self):
        for label in (NodeLabel.ATTACK_CHAIN, NodeLabel.LOG_EVENT, NodeLabel.HOST, NodeLabel.PROCESS, NodeLabel.USER,
                      NodeLabel.FILE, NodeLabel.NETWORK_FLOW, NodeLabel.TECHNIQUE, NodeLabel.TACTIC):
            self.assertIn(label, graph_service.COUNTED_LABELS)


class SchemaStatus(ServiceCase):
    async def test_it_is_the_schema_managers_answer(self):
        self.fake.respond("SHOW INDEXES", schema_rows()[0])
        self.fake.respond("SHOW CONSTRAINTS", schema_rows()[1])
        self.assertEqual((await self.service.schema_status())["status"], "healthy")


if __name__ == "__main__":
    unittest.main()
