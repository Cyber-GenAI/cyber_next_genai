"""Tests for ``clients/neo4j_client.py`` against a fake driver."""
import os
import unittest
from unittest import mock

for _name, _value in (
    ("ELASTIC_HOST", "https://es.test:9200"),
    ("ELASTIC_USER", "test"),
    ("ELASTIC_PASSWORD", "test"),
    ("NEO4J_PASSWORD", "test"),
):
    os.environ.setdefault(_name, _value)

from neo4j.exceptions import (  # noqa: E402
    AuthError,
    ClientError,
    ConstraintError,
    ServiceUnavailable,
    SessionExpired,
    TransientError,
)

from cyber_attack_chain.clients.neo4j_client import (  # noqa: E402
    Neo4jClient,
    Neo4jRetriesExhausted,
    is_retryable,
)
from cyber_attack_chain.config import settings as settings_module  # noqa: E402
from cyber_attack_chain.tests.fakes import FakeNeo4j, RecordingSleep  # noqa: E402
from cyber_attack_chain.utils.credentials import reveal  # noqa: E402


class ClientCase(unittest.IsolatedAsyncioTestCase):
    def make(self, fake=None, *, retries=3, database=None):
        self.fake = fake or FakeNeo4j()
        self.sleep = RecordingSleep()
        return Neo4jClient(self.fake, database=database, write_retries=retries, sleep=self.sleep)


class RetryClassification(unittest.TestCase):
    def test_connection_loss_and_transient_errors_are_retryable(self):
        for exc in (ServiceUnavailable("down"), SessionExpired("gone"), TransientError("deadlock")):
            with self.subTest(exc=type(exc).__name__):
                self.assertTrue(is_retryable(exc))

    def test_permanent_errors_are_not(self):
        for exc in (ClientError("syntax"), ConstraintError("duplicate"), AuthError("bad password"), ValueError("x"), RuntimeError("y")):
            with self.subTest(exc=type(exc).__name__):
                self.assertFalse(is_retryable(exc))

    def test_the_message_text_plays_no_part(self):
        self.assertFalse(is_retryable(ClientError("timeout while connecting: ServiceUnavailable")))
        self.assertTrue(is_retryable(ServiceUnavailable("something unrelated")))


class Reads(ClientCase):
    async def test_a_read_returns_records_as_dicts(self):
        client = self.make()
        self.fake.respond("MATCH (n)", [{"n": 1}, {"n": 2}])
        rows = await client.execute_read("MATCH (n) RETURN n", {"x": 1})
        self.assertEqual(rows, [{"n": 1}, {"n": 2}])
        self.assertEqual(self.fake.statements, [("MATCH (n) RETURN n", {"x": 1})])
        self.assertEqual(self.fake.transactions[0].kind, "read")

    async def test_missing_parameters_become_an_empty_mapping(self):
        client = self.make()
        await client.execute_read("RETURN 1")
        self.assertEqual(self.fake.statements, [("RETURN 1", {})])

    async def test_reads_are_retried_too(self):
        client = self.make(FakeNeo4j([ServiceUnavailable("down")]))
        self.fake.respond("RETURN 1", [{"ok": 1}])
        self.assertEqual(await client.execute_read("RETURN 1"), [{"ok": 1}])
        self.assertEqual(self.fake.attempts, 2)

    async def test_a_batch_of_reads_is_one_read_transaction_answering_in_order(self):
        client = self.make()
        self.fake.respond("Q1", [{"a": 1}])
        self.fake.respond("Q3", [{"c": 3}, {"c": 4}])
        answers = await client.execute_read_batch([("Q1", {"x": 1}), ("Q2", None), ("Q3", {})])
        self.assertEqual(answers, [[{"a": 1}], [], [{"c": 3}, {"c": 4}]])
        self.assertEqual([t.kind for t in self.fake.transactions], ["read"])
        self.assertEqual(self.fake.transactions[0].statements, [("Q1", {"x": 1}), ("Q2", {}), ("Q3", {})])

    async def test_an_empty_batch_of_reads_touches_nothing(self):
        client = self.make()
        self.assertEqual(await client.execute_read_batch([]), [])
        self.assertEqual((self.fake.attempts, self.fake.sessions), (0, []))

    async def test_a_batch_of_reads_is_retried_as_a_whole_without_doubling_its_answers(self):
        client = self.make(FakeNeo4j([ServiceUnavailable("down")]))
        self.fake.respond("Q1", [{"a": 1}])
        self.fake.respond("Q2", [{"b": 2}])
        self.assertEqual(await client.execute_read_batch([("Q1", {}), ("Q2", {})]), [[{"a": 1}], [{"b": 2}]])
        self.assertEqual(self.fake.attempts, 2)

    async def test_a_failing_read_of_a_batch_is_raised_and_not_retried_when_it_is_permanent(self):
        client = self.make()
        self.fake.fail_statement("Q2", ClientError("syntax"))
        with self.assertLogs("cyber_attack_chain.clients.neo4j_client", "ERROR"):
            with self.assertRaises(ClientError):
                await client.execute_read_batch([("Q1", {}), ("Q2", {}), ("Q3", {})])
        self.assertEqual(self.fake.attempts, 1)
        self.assertEqual([q for q, _ in self.fake.statements], ["Q1", "Q2"])


class Writes(ClientCase):
    async def test_a_single_write_runs_in_one_write_transaction(self):
        client = self.make()
        self.fake.count_per_statement = ("nodes_created",)
        counters = await client.execute_write("CREATE (n:X)", {"a": 1})
        self.assertEqual(self.fake.statements, [("CREATE (n:X)", {"a": 1})])
        self.assertEqual([t.kind for t in self.fake.transactions], ["write"])
        self.assertTrue(self.fake.transactions[0].committed)
        self.assertEqual(counters["nodes_created"], 1)

    async def test_a_batch_runs_in_a_single_transaction_in_order(self):
        client = self.make()
        self.fake.count_per_statement = ("nodes_created", "properties_set")
        counters = await client.execute_write_batch([("Q1", {"a": 1}), ("Q2", {}), ("Q3", None)])
        self.assertEqual(len(self.fake.transactions), 1)
        self.assertEqual([q for q, _ in self.fake.transactions[0].statements], ["Q1", "Q2", "Q3"])
        self.assertEqual(self.fake.statements[2], ("Q3", {}))
        self.assertEqual((counters["nodes_created"], counters["properties_set"]), (3, 3))

    async def test_an_empty_batch_touches_nothing(self):
        client = self.make()
        counters = await client.execute_write_batch([])
        self.assertEqual(self.fake.attempts, 0)
        self.assertEqual(self.fake.sessions, [])
        self.assertTrue(all(value == 0 for value in counters.values()))

    async def test_a_failing_statement_rolls_the_whole_batch_back_and_is_not_retried(self):
        client = self.make()
        self.fake.fail_statement("Q2", ConstraintError("duplicate"))
        with self.assertLogs("cyber_attack_chain.clients.neo4j_client", "ERROR"):
            with self.assertRaises(ConstraintError):
                await client.execute_write_batch([("Q1", {}), ("Q2", {}), ("Q3", {})])
        self.assertEqual(self.fake.attempts, 1)
        self.assertFalse(self.fake.transactions[0].committed)
        self.assertEqual([q for q, _ in self.fake.statements], ["Q1", "Q2"])  # Q3 never ran
        self.assertEqual(self.sleep.delays, [])

    async def test_parameters_never_reach_the_log(self):
        client = self.make()
        self.fake.fail_statement("Q1", ClientError("syntax error"))
        with self.assertLogs("cyber_attack_chain.clients.neo4j_client", "ERROR") as logs:
            with self.assertRaises(ClientError):
                await client.execute_write("Q1", {"commandLine": "TOP-SECRET-TOKEN"})
        self.assertNotIn("TOP-SECRET-TOKEN", "\n".join(logs.output))


class Retries(ClientCase):
    async def test_a_connection_loss_is_retried_with_growing_delays(self):
        client = self.make(FakeNeo4j([ServiceUnavailable("down"), SessionExpired("expired")]))
        await client.execute_write("Q", {})
        self.assertEqual(self.fake.attempts, 3)
        self.assertEqual(len(self.fake.committed), 1)
        first, second = self.sleep.delays
        self.assertTrue(1.6 <= first <= 2.4, first)  # 2 s, +-20 % jitter
        self.assertTrue(3.2 <= second <= 4.8, second)  # 4 s

    async def test_a_transient_error_is_retried(self):
        client = self.make(FakeNeo4j([TransientError("deadlock")]))
        await client.execute_write("Q")
        self.assertEqual(self.fake.attempts, 2)

    async def test_retries_are_bounded_and_the_last_error_is_kept(self):
        down = [ServiceUnavailable(f"down {i}") for i in range(10)]
        client = self.make(FakeNeo4j(down), retries=2)
        with self.assertRaises(Neo4jRetriesExhausted) as caught:
            await client.execute_write("Q")
        error = caught.exception
        self.assertEqual(self.fake.attempts, 3)
        self.assertEqual(error.attempts, 3)
        self.assertIsInstance(error, ConnectionError)  # what callers of the earlier client caught
        self.assertIs(error.last_error, down[2])
        self.assertIs(error.__cause__, down[2])
        self.assertEqual(len(self.sleep.delays), 2)

    async def test_zero_retries_means_one_attempt(self):
        client = self.make(FakeNeo4j([ServiceUnavailable("down")]), retries=0)
        with self.assertRaises(Neo4jRetriesExhausted):
            await client.execute_write("Q")
        self.assertEqual(self.fake.attempts, 1)
        self.assertEqual(self.sleep.delays, [])

    async def test_the_delay_is_capped(self):
        client = self.make(FakeNeo4j([ServiceUnavailable("down")] * 20), retries=12)
        with self.assertRaises(Neo4jRetriesExhausted):
            await client.execute_write("Q")
        self.assertLessEqual(max(self.sleep.delays), 30 * 1.2)

    async def test_a_permanent_error_is_raised_untouched(self):
        client = self.make(FakeNeo4j([AuthError("bad credentials")]))
        with self.assertRaises(AuthError):
            await client.execute_write("Q")
        self.assertEqual(self.fake.attempts, 1)

    async def test_a_batch_that_failed_midway_starts_over_from_its_first_statement(self):
        client = self.make()
        self.fake.fail_statement("Q2", ServiceUnavailable("dropped"), once=True)  # the link dies after Q1
        await client.execute_write_batch([("Q1", {}), ("Q2", {})])
        self.assertEqual([t.committed for t in self.fake.transactions], [False, True])
        self.assertEqual([q for q, _ in self.fake.transactions[0].statements], ["Q1", "Q2"])
        self.assertEqual([q for q, _ in self.fake.transactions[1].statements], ["Q1", "Q2"])


class BulkWrites(ClientCase):
    async def test_rows_are_split_into_chunks_one_transaction_each(self):
        client = self.make()
        self.fake.count_per_statement = ("nodes_created",)
        rows = [{"i": i} for i in range(2500)]
        counters = await client.execute_bulk_write("UNWIND $batch AS row CREATE (n {i: row.i})", rows, chunk_size=1000)
        self.assertEqual([len(params["batch"]) for _, params in self.fake.statements], [1000, 1000, 500])
        self.assertEqual(len(self.fake.committed), 3)
        self.assertEqual(self.fake.statements[2][1]["batch"][0], {"i": 2000})
        self.assertEqual(counters["nodes_created"], 3)

    async def test_the_parameter_name_can_be_chosen(self):
        client = self.make()
        await client.execute_bulk_write("UNWIND $rows AS r RETURN r", [{"a": 1}], param_name="rows")
        self.assertEqual(list(self.fake.statements[0][1]), ["rows"])

    async def test_no_rows_no_transaction(self):
        client = self.make()
        await client.execute_bulk_write("UNWIND $batch AS row RETURN row", [])
        self.assertEqual(self.fake.attempts, 0)

    async def test_a_bad_chunk_size_is_rejected(self):
        client = self.make()
        with self.assertRaises(ValueError):
            await client.execute_bulk_write("Q", [{"a": 1}], chunk_size=0)


class Lifecycle(ClientCase):
    async def test_close_is_idempotent(self):
        client = self.make()
        await client.close()
        await client.close()
        self.assertEqual(self.fake.closed, 1)

    async def test_the_context_manager_closes_the_driver(self):
        fake = FakeNeo4j()
        async with Neo4jClient(fake, database=None, write_retries=0) as client:
            self.assertIsInstance(client, Neo4jClient)
        self.assertEqual(fake.closed, 1)

    async def test_the_context_manager_closes_on_error_too(self):
        fake = FakeNeo4j()
        with self.assertRaises(RuntimeError):
            async with Neo4jClient(fake, database=None, write_retries=0):
                raise RuntimeError("boom")
        self.assertEqual(fake.closed, 1)

    async def test_verify_connectivity_delegates_and_propagates(self):
        client = self.make()
        await client.verify_connectivity()
        self.assertEqual(self.fake.verified, 1)
        self.fake.verify_error = ServiceUnavailable("no route")
        with self.assertRaises(ServiceUnavailable):
            await client.verify_connectivity()


class Configuration(ClientCase):
    async def test_the_database_is_passed_to_every_session(self):
        client = self.make(database="graph")
        await client.execute_read("RETURN 1")
        await client.execute_write("Q")
        self.assertEqual(self.fake.sessions, ["graph", "graph"])

    async def test_without_a_database_the_servers_default_is_used(self):
        client = self.make(database=None)
        await client.execute_read("RETURN 1")
        self.assertEqual(self.fake.sessions, [None])

    async def test_omitted_options_come_from_the_settings(self):
        fake = FakeNeo4j()
        with mock.patch.object(settings_module.settings, "NEO4J_DATABASE", "from-settings"), mock.patch.object(
            settings_module.settings, "NEO4J_WRITE_RETRIES", 7
        ):
            client = Neo4jClient(fake)
        self.assertEqual((client.database, client.write_retries), ("from-settings", 7))

    async def test_an_explicit_none_beats_the_settings(self):
        with mock.patch.object(settings_module.settings, "NEO4J_DATABASE", "from-settings"):
            client = Neo4jClient(FakeNeo4j(), database=None, write_retries=1)
        self.assertIsNone(client.database)

    async def test_negative_retries_are_rejected(self):
        with self.assertRaises(ValueError):
            Neo4jClient(FakeNeo4j(), database=None, write_retries=-1)

    async def test_the_driver_is_built_from_the_settings_when_none_is_given(self):
        built = {}

        def fake_driver(uri, auth=None, **kwargs):
            built.update(uri=uri, auth=auth, **kwargs)
            return FakeNeo4j()

        with mock.patch("cyber_attack_chain.clients.neo4j_client.AsyncGraphDatabase.driver", fake_driver):
            Neo4jClient(database=None, write_retries=0)
        self.assertEqual(built["uri"], settings_module.settings.NEO4J_URI)
        self.assertEqual(
            built["auth"],
            (settings_module.settings.NEO4J_USER, reveal(settings_module.settings.NEO4J_PASSWORD)),
        )  # the plain password, not the masked SecretStr
        self.assertEqual(built["max_connection_pool_size"], settings_module.settings.NEO4J_MAX_POOL_SIZE)
        self.assertEqual(built["connection_acquisition_timeout"], settings_module.settings.NEO4J_ACQUIRE_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
