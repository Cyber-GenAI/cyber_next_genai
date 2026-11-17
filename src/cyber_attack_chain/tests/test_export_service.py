"""Tests for ``services/export_service.py``: exporting the stored chains as graph samples."""
import asyncio
import itertools
import os
import unittest

for _name, _value in (
    ("ELASTIC_HOST", "https://es.test:9200"),
    ("ELASTIC_USER", "test"),
    ("ELASTIC_PASSWORD", "test"),
    ("NEO4J_PASSWORD", "test"),
):
    os.environ.setdefault(_name, _value)

from neo4j.exceptions import ClientError, TransientError  # noqa: E402

from cyber_attack_chain.clients.neo4j_client import Neo4jClient, Neo4jRetriesExhausted  # noqa: E402
from cyber_attack_chain.services import export_service  # noqa: E402
from cyber_attack_chain.services.attack_chain_service import AsyncDataManager  # noqa: E402
from cyber_attack_chain.services.export_service import ExportResult, GraphExporter  # noqa: E402
from cyber_attack_chain.services.graph_service import GraphQueryService  # noqa: E402
from cyber_attack_chain.tests.factories import graph_rows  # noqa: E402
from cyber_attack_chain.tests.fakes import GRAPH_MARKERS, FakeNeo4j, RecordingSleep, serve_chain_graphs  # noqa: E402
from cyber_attack_chain.transformers.neo4j_to_gnn import GraphSampleBuilder  # noqa: E402


def graphs_of(count):
    return {f"chain-{n}": graph_rows(f"chain-{n}") for n in range(count)}


class ExporterCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fake = FakeNeo4j()
        self.sleep = RecordingSleep()
        self.client = Neo4jClient(self.fake, database=None, write_retries=1, sleep=self.sleep)
        self.graph = GraphQueryService(self.client)
        self.samples = []

    def exporter(self, **options):
        return GraphExporter(self.graph, **options)

    def listings(self):
        return [params for query, params in self.fake.statements if "SKIP $skip" in query]


class Exporting(ExporterCase):
    async def test_every_chain_becomes_one_sample_in_listing_order(self):
        graphs = graphs_of(3)
        serve_chain_graphs(self.fake, graphs)
        result = await self.exporter().export(self.samples.append)
        self.assertEqual([s["chainId"] for s in self.samples], ["chain-0", "chain-1", "chain-2"])
        self.assertEqual((result.chains_listed, result.exported, result.failures, result.ok), (3, 3, [], True))

    async def test_a_sample_is_what_the_builder_makes_of_the_rows(self):
        serve_chain_graphs(self.fake, graphs_of(1))
        await self.exporter().export(self.samples.append)
        self.assertEqual(self.samples, [GraphSampleBuilder.build(graph_rows("chain-0"))])

    async def test_nothing_stored_exports_nothing(self):
        serve_chain_graphs(self.fake, {})
        result = await self.exporter().export(self.samples.append)
        self.assertEqual((self.samples, result.chains_listed, result.exported, result.ok), ([], 0, 0, True))

    async def test_the_filters_travel_as_parameters(self):
        serve_chain_graphs(self.fake, graphs_of(1))
        await self.exporter().export(self.samples.append, limit=7, min_size=3, min_risk=40)
        self.assertEqual(self.listings()[0], {"limit": 7, "minSize": 3, "minRisk": 40, "skip": 0})


class Paging(ExporterCase):
    async def test_chains_are_listed_a_page_at_a_time_without_exceeding_the_limit(self):
        serve_chain_graphs(self.fake, graphs_of(9))
        result = await self.exporter(page_size=2).export(self.samples.append, limit=5)
        self.assertEqual(self.listings(), [
            {"limit": 2, "minSize": 1, "minRisk": 0, "skip": 0},
            {"limit": 2, "minSize": 1, "minRisk": 0, "skip": 2},
            {"limit": 1, "minSize": 1, "minRisk": 0, "skip": 4},
        ])
        self.assertEqual([s["chainId"] for s in self.samples], [f"chain-{n}" for n in range(5)])
        self.assertEqual(result.exported, 5)

    async def test_fewer_chains_than_the_limit_end_with_the_short_page(self):
        serve_chain_graphs(self.fake, graphs_of(3))
        result = await self.exporter(page_size=2).export(self.samples.append, limit=100)
        self.assertEqual(len(self.listings()), 2)  # a page of 2, then a page of 1 < 2
        self.assertEqual(result.exported, 3)

    async def test_a_full_last_page_costs_one_more_query_that_finds_nothing(self):
        serve_chain_graphs(self.fake, graphs_of(4))
        result = await self.exporter(page_size=2).export(self.samples.append, limit=100)
        self.assertEqual(len(self.listings()), 3)
        self.assertEqual(result.exported, 4)

    async def test_a_chain_listed_twice_is_exported_once(self):
        serve_chain_graphs(self.fake, graphs_of(2))
        marker, listing = self.fake.responses[0]
        self.fake.responses[0] = (marker, lambda query, params: listing(query, params) * 2)  # every row twice
        result = await self.exporter().export(self.samples.append)
        self.assertEqual([s["chainId"] for s in self.samples], ["chain-0", "chain-1"])
        self.assertEqual((result.chains_listed, result.exported), (2, 2))

    async def test_rows_without_a_usable_id_are_not_counted(self):
        serve_chain_graphs(self.fake, graphs_of(1))
        self.fake.responses.insert(0, ("ORDER BY c.lastTimestamp DESC", [{"chainId": None}, {"chainId": ""}, {"chainId": 5}, {}, {"chainId": "chain-0"}]))
        result = await self.exporter().export(self.samples.append)
        self.assertEqual((result.chains_listed, result.exported), (1, 1))

    async def test_the_limit_and_the_page_size_are_checked(self):
        for bad in (0, -1, export_service.MAX_EXPORT + 1):
            with self.assertRaises(ValueError):
                await self.exporter().export(self.samples.append, limit=bad)
        for bad in (0, 1001):
            with self.assertRaises(ValueError):
                self.exporter(page_size=bad)
        with self.assertRaises(ValueError):
            self.exporter(max_consecutive_failures=0)
        self.assertEqual(self.fake.statements, [])


class WhenAChainCannotBeExported(ExporterCase):
    async def test_it_is_recorded_and_the_others_are_still_exported(self):
        graphs = graphs_of(3)
        graphs["chain-1"]["events"] = []  # nothing to make a graph of
        serve_chain_graphs(self.fake, graphs)
        result = await self.exporter().export(self.samples.append)
        self.assertEqual([s["chainId"] for s in self.samples], ["chain-0", "chain-2"])
        self.assertEqual((result.chains_listed, result.exported, result.ok), (3, 2, False))
        (failure,) = result.failures
        self.assertEqual(failure["chainId"], "chain-1")
        self.assertIn("ValueError", failure["error"])
        self.assertIn("no events", failure["error"])

    async def test_a_chain_that_disappears_between_the_listing_and_the_read_is_recorded(self):
        graphs = graphs_of(2)
        serve_chain_graphs(self.fake, graphs)
        listing = self.fake.responses[0][1]
        self.fake.responses[0] = (self.fake.responses[0][0], lambda q, p: listing(q, p) + [dict(graph_rows("chain-ghost")["chain"])])
        result = await self.exporter().export(self.samples.append)
        self.assertEqual(result.exported, 2)
        self.assertEqual([f["chainId"] for f in result.failures], ["chain-ghost"])
        self.assertIn("LookupError", result.failures[0]["error"])

    async def test_a_permanent_database_error_for_one_chain_is_recorded(self):
        serve_chain_graphs(self.fake, graphs_of(2))
        self.fake.fail_statement("r.step AS step", ClientError("bad data"), once=True)  # only the first chain's read
        with self.assertLogs("cyber_attack_chain", "WARNING"):
            result = await self.exporter().export(self.samples.append)
        self.assertEqual([s["chainId"] for s in self.samples], ["chain-1"])
        self.assertEqual([f["chainId"] for f in result.failures], ["chain-0"])
        self.assertIn("ClientError", result.failures[0]["error"])

    async def test_ten_failures_in_a_row_stop_the_export(self):
        graphs = graphs_of(15)
        for graph in graphs.values():
            graph["events"] = []
        serve_chain_graphs(self.fake, graphs)
        with self.assertLogs("cyber_attack_chain", "ERROR"):
            result = await self.exporter(page_size=100).export(self.samples.append)
        self.assertTrue(result.stopped_early)
        self.assertEqual((result.chains_listed, len(result.failures), result.exported, result.ok), (10, 10, 0, False))

    async def test_a_success_resets_the_count(self):
        graphs = graphs_of(19)
        for n, graph in enumerate(graphs.values()):
            if n != 9:  # nine failures, one success, nine failures: never ten in a row
                graph["events"] = []
        serve_chain_graphs(self.fake, graphs)
        with self.assertLogs("cyber_attack_chain", "WARNING"):
            result = await self.exporter().export(self.samples.append)
        self.assertFalse(result.stopped_early)
        self.assertEqual((result.chains_listed, result.exported, len(result.failures)), (19, 1, 18))

    async def test_the_threshold_can_be_chosen(self):
        graphs = graphs_of(5)
        for graph in graphs.values():
            graph["events"] = []
        serve_chain_graphs(self.fake, graphs)
        with self.assertLogs("cyber_attack_chain", "ERROR"):
            result = await self.exporter(max_consecutive_failures=2).export(self.samples.append)
        self.assertEqual((result.chains_listed, result.stopped_early), (2, True))


class WhenTheDatabaseOrTheSinkFails(ExporterCase):
    async def test_an_unreachable_database_stops_the_export_at_once(self):
        serve_chain_graphs(self.fake, graphs_of(3))
        self.fake.fail_statement("r.step AS step", TransientError("deadlock"))
        with self.assertLogs("cyber_attack_chain", "WARNING"):
            with self.assertRaises(Neo4jRetriesExhausted):
                await self.exporter().export(self.samples.append)
        self.assertEqual(self.samples, [])

    async def test_samples_made_before_the_failure_were_already_handed_over(self):
        serve_chain_graphs(self.fake, graphs_of(3))
        original = self.graph.get_chain_graph
        reads = []

        async def third_read_fails(chain_id):
            reads.append(chain_id)
            if len(reads) == 3:
                raise Neo4jRetriesExhausted("the database went away", 2, TransientError("deadlock"))
            return await original(chain_id)

        self.graph.get_chain_graph = third_read_fails
        with self.assertRaises(Neo4jRetriesExhausted):
            await self.exporter().export(self.samples.append)
        self.assertEqual([s["chainId"] for s in self.samples], ["chain-0", "chain-1"])
        self.assertEqual(reads, ["chain-0", "chain-1", "chain-2"])

    async def test_a_sink_that_cannot_write_is_not_blamed_on_the_chain(self):
        serve_chain_graphs(self.fake, graphs_of(3))
        written = []

        def full_disk(sample):
            if written:
                raise OSError(28, "No space left on device")
            written.append(sample)

        with self.assertRaises(OSError):
            await self.exporter().export(full_disk)
        self.assertEqual(len(written), 1)

    async def test_cancellation_is_not_swallowed(self):
        class Stub:
            async def list_chains(self, **options):
                return [{"chainId": "c"}]

            async def get_chain_graph(self, chain_id):
                raise asyncio.CancelledError()

        with self.assertRaises(asyncio.CancelledError):
            await GraphExporter(Stub()).export(self.samples.append)

    async def test_a_failure_to_list_is_raised(self):
        self.fake.fail_statement("SKIP $skip", ClientError("no such property"))
        with self.assertLogs("cyber_attack_chain", "ERROR"):
            with self.assertRaises(ClientError):
                await self.exporter().export(self.samples.append)


class WhenAChainIsStoredAgainWhileItIsRead(ExporterCase):
    async def test_a_chain_that_never_holds_still_is_reported_and_the_export_goes_on(self):
        graphs = graphs_of(3)
        counter = itertools.count()

        def header(query, params):  # chain-1 changes between the first and the last read of the header, every time
            row = dict(graphs[params["chainId"]]["chain"])
            if params["chainId"] == "chain-1":
                row["storedAt"] = str(next(counter))
            return [row]

        self.fake.respond(GRAPH_MARKERS["chain"], header)  # takes precedence over the plain answer below
        serve_chain_graphs(self.fake, graphs)
        with self.assertLogs("cyber_attack_chain", "WARNING"):
            result = await self.exporter().export(self.samples.append)
        self.assertEqual([s["chainId"] for s in self.samples], ["chain-0", "chain-2"])
        self.assertEqual([failure["chainId"] for failure in result.failures], ["chain-1"])
        self.assertTrue(result.failures[0]["error"].startswith("GraphChanged: chain chain-1 was stored again"))
        self.assertEqual((result.chains_listed, result.exported, result.ok), (3, 2, False))


class Result(unittest.TestCase):
    def test_it_is_ok_only_without_failures_and_without_stopping_early(self):
        self.assertTrue(ExportResult().ok)
        self.assertFalse(ExportResult(failures=[{"chainId": "c", "error": "e"}]).ok)
        self.assertFalse(ExportResult(stopped_early=True).ok)

    def test_it_describes_itself_for_json(self):
        result = ExportResult(chains_listed=3, exported=2, failures=[{"chainId": "c", "error": "boom"}])
        self.assertEqual(
            result.to_dict(),
            {"ok": False, "chainsListed": 3, "exported": 2, "failed": [{"chainId": "c", "error": "boom"}], "stoppedEarly": False},
        )

    def test_the_description_is_a_copy(self):
        result = ExportResult(failures=[{"chainId": "c", "error": "e"}])
        result.to_dict()["failed"][0]["error"] = "changed"
        self.assertEqual(result.failures[0]["error"], "e")


class ThroughTheDataManager(unittest.IsolatedAsyncioTestCase):
    async def test_the_manager_exports_with_its_own_neo4j_client(self):
        fake = FakeNeo4j()
        serve_chain_graphs(fake, graphs_of(2))
        manager = AsyncDataManager(neo4j_client=Neo4jClient(fake, database=None, write_retries=0))
        samples = []
        result = await manager.export_graph_samples(samples.append, limit=10, min_size=2, min_risk=5)
        self.assertEqual((result.exported, [s["chainId"] for s in samples]), (2, ["chain-0", "chain-1"]))
        self.assertEqual(fake.statements[0][1], {"limit": 10, "minSize": 2, "minRisk": 5, "skip": 0})


if __name__ == "__main__":
    unittest.main()
