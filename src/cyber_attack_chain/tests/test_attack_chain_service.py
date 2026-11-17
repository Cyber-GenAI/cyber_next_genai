"""
Tests for ``services/attack_chain_service.py``: the pipeline from alerts to the two stores.

Elasticsearch is a small fake that serves prepared chains and keeps what it is given; Neo4j is
the real ``Neo4jClient`` over the fake driver of ``fakes.py``, so the statements that would run
are recorded transaction by transaction.
"""
import asyncio
import copy
import inspect
import json
import logging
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

from neo4j.exceptions import ClientError, ServiceUnavailable  # noqa: E402

from cyber_attack_chain.clients.elastic_client import ChainStorageError, ElasticSearchClient  # noqa: E402
from cyber_attack_chain.clients.neo4j_client import Neo4jClient  # noqa: E402
from cyber_attack_chain.db.schema import Neo4jSchemaManager  # noqa: E402
from cyber_attack_chain.services import attack_chain_service  # noqa: E402
from cyber_attack_chain.services.attack_chain_service import (  # noqa: E402
    AsyncDataManager,
    ChainOutcome,
    PipelineResult,
    SchemaSetupError,
)
from cyber_attack_chain.tests.factories import buckets_of, chain_id, scenario, three_chains  # noqa: E402
from cyber_attack_chain.tests.fakes import FakeElastic, FakeNeo4j, RecordingSleep, schema_rows  # noqa: E402
from cyber_attack_chain.transformers.sepses_to_neo4j import SEPSesToNeo4jTransformer  # noqa: E402


class FailingTransformer:
    """A Neo4j transformer that cannot express one particular chain."""

    def __init__(self, bad_chain_id):
        self.bad_chain_id = bad_chain_id

    def generate_chain_statements(self, chain):
        if chain.chain_id == self.bad_chain_id:
            raise ValueError("cannot be expressed as Cypher")
        return SEPSesToNeo4jTransformer.generate_chain_statements(chain)


class PipelineCase(unittest.IsolatedAsyncioTestCase):
    """A manager over the fake Elasticsearch and a real ``Neo4jClient`` on a fake driver with a complete schema."""

    def setUp(self):
        logging.disable(logging.CRITICAL)  # the failure paths log errors on purpose
        self.addCleanup(logging.disable, logging.NOTSET)
        self.neo = FakeNeo4j()
        indexes, constraints = schema_rows()
        self.neo.respond("SHOW INDEXES", indexes)
        self.neo.respond("SHOW CONSTRAINTS", constraints)
        self.sleep = RecordingSleep()
        self.es = FakeElastic(buckets_of(scenario()))

    def manager(self, write_retries=0, **parts):
        client = Neo4jClient(self.neo, database=None, write_retries=write_retries, sleep=self.sleep)
        return AsyncDataManager(es_client=self.es, neo4j_client=client, **parts)

    def chain_transactions(self, committed=None):
        """The write transactions that stored a chain (not the schema statements)."""
        found = [t for t in self.neo.transactions if t.kind == "write" and any("SET c = $props" in q for q, _ in t.statements)]
        return found if committed is None else [t for t in found if t.committed == committed]

    def reject_chain(self, chain_id_, error):
        """Neo4j refuses to write this one chain (the others are written normally)."""

        def respond(query, params):
            if params.get("chainId") == chain_id_:
                raise error
            return []

        self.neo.respond("SET c = $props", respond)

    def create_statements(self, kind):
        return [q for q, _ in self.neo.statements if q.startswith(f"CREATE {kind}")]


class OneRun(PipelineCase):
    async def test_the_chain_goes_to_both_stores(self):
        result = await self.manager().run_pipeline()
        expected = chain_id(self.es.buckets[0])
        self.assertTrue(result.ok)
        self.assertEqual(result.chains_found, 1)
        self.assertEqual(result.stored_ids, [expected])
        self.assertEqual((result.elasticsearch_stored, result.neo4j_stored), (1, 1))
        outcome = result.outcomes[0]
        self.assertEqual((outcome.chain_id, outcome.events, outcome.errors), (expected, 4, {}))
        self.assertEqual([doc["chainId"] for doc in self.es.stored], [expected])
        self.assertEqual(len(self.es.stored[0]["logEvents"]), 4)
        self.assertEqual(len(self.chain_transactions(committed=True)), 1)

    async def test_all_statements_of_a_chain_share_one_transaction(self):
        result = await self.manager().run_pipeline()
        (transaction,) = self.chain_transactions()
        self.assertTrue(transaction.committed)
        self.assertEqual(len(transaction.statements), result.outcomes[0].statements)
        self.assertIn("DELETE r", transaction.statements[0][0])  # a repeat run starts by clearing what the last one attached

    async def test_every_chain_is_written_with_its_own_id_only(self):
        self.es.buckets = three_chains()
        await self.manager().run_pipeline()
        seen = []
        for transaction in self.chain_transactions(committed=True):
            ids = {params["chainId"] for _, params in transaction.statements if "chainId" in params}
            self.assertEqual(len(ids), 1)
            seen.extend(ids)
        self.assertEqual(seen, [chain_id(bucket) for bucket in self.es.buckets])

    async def test_running_again_stores_the_same_thing(self):
        manager = self.manager()
        first = await manager.run_pipeline()
        second = await manager.run_pipeline()
        self.assertEqual(first.stored_ids, second.stored_ids)  # the chain id is the document id: a replace, not a copy
        before, after = self.es.stored
        before.pop("storedAt")
        after.pop("storedAt")
        self.assertEqual(before, after)
        one, two = self.chain_transactions()
        self.assertEqual(one.statements, two.statements)

    async def test_the_update_counters_of_all_chains_are_added_up(self):
        self.es.buckets = three_chains()
        self.neo.count_per_statement = ("nodes_created",)
        result = await self.manager().run_pipeline()
        self.assertGreater(result.neo4j_counters["nodes_created"], 0)
        self.assertEqual(result.neo4j_counters["nodes_created"], sum(o.statements for o in result.outcomes))

    async def test_the_arguments_reach_the_search(self):
        await self.manager().run_pipeline("now-1h", "now", 30, 5, 7)
        self.assertEqual(
            self.es.fetches, [dict(time_gte="now-1h", time_lte="now", min_risk_score=30, max_chains=5, max_chain_size=7)]
        )

    async def test_what_is_left_out_is_left_to_the_settings(self):
        await self.manager().run_pipeline()
        self.assertEqual(
            self.es.fetches, [dict(time_gte=None, time_lte=None, min_risk_score=None, max_chains=None, max_chain_size=None)]
        )

    async def test_the_scan_and_the_correlation_are_reported(self):
        self.es.scan = {"scanned": 120, "truncated": False}
        self.es.stats = {"usable": 118, "returned": 1}
        result = await self.manager().run_pipeline()
        self.assertEqual((result.alerts_scanned, result.scan_truncated), (120, False))
        self.assertEqual(result.correlation, {"usable": 118, "returned": 1})
        self.assertEqual(result.warnings, [])

    async def test_a_quiet_window_is_not_an_error(self):
        self.es.buckets = []
        result = await self.manager().run_pipeline()
        self.assertTrue(result.ok)
        self.assertEqual((result.chains_found, result.outcomes, result.stored_ids), (0, [], []))
        self.assertEqual(self.chain_transactions(), [])

    async def test_the_result_is_json_ready(self):
        report = (await self.manager().run_pipeline()).to_dict()
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertEqual(report["chains"][0]["chainId"], chain_id(self.es.buckets[0]))
        self.assertTrue(report["ok"])
        self.assertFalse(report["dryRun"])

    async def test_process_attack_chains_returns_the_stored_ids(self):
        self.es.buckets = three_chains()
        ids = await self.manager().process_attack_chains(min_risk_score=10)
        self.assertEqual(ids, [chain_id(bucket) for bucket in self.es.buckets])
        self.assertEqual(self.es.fetches[0]["min_risk_score"], 10)

    async def test_process_attack_chains_leaves_out_what_elasticsearch_refused(self):
        self.es.buckets = three_chains()
        ids = [chain_id(bucket) for bucket in self.es.buckets]
        self.es.store_errors[ids[1]] = ChainStorageError("mapper_parsing_exception")
        self.assertEqual(await self.manager().process_attack_chains(), [ids[0], ids[2]])

    async def test_an_error_while_searching_is_not_hidden(self):
        self.es.fetch_error = RuntimeError("search failed")
        with self.assertRaisesRegex(RuntimeError, "search failed"):
            await self.manager().run_pipeline()
        self.assertEqual((self.es.stored, self.chain_transactions()), ([], []))


class SchemaSetup(PipelineCase):
    def empty_database(self):
        self.neo = FakeNeo4j()  # SHOW INDEXES / SHOW CONSTRAINTS find nothing

    async def test_a_complete_schema_is_left_alone(self):
        result = await self.manager().run_pipeline()
        self.assertEqual(result.schema["status"], "present")
        self.assertEqual((self.create_statements("CONSTRAINT"), self.create_statements("INDEX")), ([], []))

    async def test_a_missing_schema_is_created(self):
        self.empty_database()
        result = await self.manager().run_pipeline()
        self.assertTrue(result.ok)
        self.assertEqual(result.schema["status"], "created")
        self.assertEqual(len(self.create_statements("CONSTRAINT")), len(Neo4jSchemaManager.CONSTRAINTS))
        self.assertEqual(len(self.create_statements("INDEX")), len(Neo4jSchemaManager.INDEXES))

    async def test_the_schema_is_checked_once_per_manager(self):
        self.empty_database()
        manager = self.manager()
        await manager.run_pipeline()
        statements = len(self.neo.statements)
        constraints = len(self.create_statements("CONSTRAINT"))
        second = await manager.run_pipeline()
        self.assertEqual(len(self.create_statements("CONSTRAINT")), constraints)
        self.assertEqual(second.schema["status"], "created")  # what was learned the first time
        self.assertFalse([q for q, _ in self.neo.statements[statements:] if q.startswith(("SHOW", "CREATE"))])
        self.assertTrue(manager.schema_initialized)

    async def test_the_constraints_are_created_before_anything_is_fetched_or_written(self):
        self.empty_database()
        await self.manager().run_pipeline()
        order = [q for q, _ in self.neo.statements]
        first_write = next(i for i, q in enumerate(order) if "SET c = $props" in q)
        last_ddl = max(i for i, q in enumerate(order) if q.startswith("CREATE"))
        self.assertLess(last_ddl, first_write)

    async def test_a_constraint_that_cannot_be_created_stops_the_run_before_the_search(self):
        self.empty_database()
        self.neo.fail_statement("CREATE CONSTRAINT", ClientError("permission denied"))
        with self.assertRaises(SchemaSetupError) as caught:
            await self.manager().run_pipeline()
        self.assertIn("constraint", str(caught.exception))
        self.assertIn("permission denied", str(caught.exception))
        self.assertEqual((self.es.fetches, self.es.stored, self.chain_transactions()), ([], [], []))

    async def test_an_index_that_cannot_be_created_is_a_warning_and_the_run_goes_on(self):
        self.empty_database()
        self.neo.fail_statement("CREATE INDEX", ClientError("no"))
        result = await self.manager().run_pipeline()
        self.assertTrue(result.ok)
        self.assertEqual(len(result.schema["failures"]), len(Neo4jSchemaManager.INDEXES))
        self.assertTrue(any("index" in warning and "could not be created" in warning for warning in result.warnings))

    async def test_a_schema_that_cannot_be_read_stops_the_run(self):
        self.neo.fail_statement("SHOW INDEXES", ClientError("not authorized"))
        with self.assertRaisesRegex(SchemaSetupError, "cannot read the Neo4j schema"):
            await self.manager().run_pipeline()
        self.assertEqual((self.es.fetches, self.chain_transactions()), ([], []))

    async def test_the_schema_check_can_be_skipped(self):
        result = await self.manager().run_pipeline(ensure_schema=False)
        self.assertIsNone(result.schema)
        self.assertFalse([q for q, _ in self.neo.statements if q.startswith("SHOW")])
        self.assertTrue(result.ok)

    async def test_a_schema_with_indexes_still_building_does_not_hold_the_run_back(self):
        indexes, constraints = schema_rows(index_state="POPULATING")
        self.neo = FakeNeo4j()
        self.neo.respond("SHOW INDEXES", indexes)
        self.neo.respond("SHOW CONSTRAINTS", constraints)
        result = await self.manager().run_pipeline()
        self.assertTrue(result.ok)
        self.assertEqual(result.schema["status"], "present")
        self.assertEqual(self.create_statements("INDEX"), [])

    async def test_initialize_schema_is_available_on_its_own(self):
        self.empty_database()
        outcome = await self.manager().initialize_schema()
        self.assertEqual(outcome["status"], "created")
        self.assertEqual(outcome["failures"], [])


class IndexTemplate(PipelineCase):
    async def test_it_is_installed_once_per_manager(self):
        manager = self.manager()
        first = await manager.run_pipeline()
        await manager.run_pipeline()
        self.assertEqual(self.es.template_calls, 1)
        self.assertEqual(first.template["name"], "attack-chains-template")

    async def test_a_refusal_is_a_warning_not_a_failure(self):
        self.es.template_error = ChainStorageError("security_exception: missing privilege manage_index_templates")
        result = await self.manager().run_pipeline()
        self.assertTrue(result.ok)
        self.assertIsNone(result.template)
        self.assertEqual(result.stored_ids, [chain_id(self.es.buckets[0])])
        self.assertTrue(any("index template" in warning and "manage_index_templates" in warning for warning in result.warnings))

    async def test_a_refused_template_is_tried_again_on_the_next_run(self):
        self.es.template_error = ChainStorageError("denied")
        manager = self.manager()
        await manager.run_pipeline()
        self.es.template_error = None
        again = await manager.run_pipeline()
        self.assertEqual(self.es.template_calls, 2)
        self.assertIsNotNone(again.template)
        self.assertEqual(again.warnings, [])

    async def test_it_is_not_installed_when_nothing_is_stored_there(self):
        await self.manager().run_pipeline(store_elasticsearch=False)
        await self.manager().run_pipeline(dry_run=True)
        self.assertEqual(self.es.template_calls, 0)


class DryRun(PipelineCase):
    async def test_nothing_is_written_or_installed(self):
        self.es.buckets = three_chains()
        result = await self.manager().run_pipeline(dry_run=True)
        self.assertTrue(result.ok and result.dry_run)
        self.assertEqual((self.es.stored, self.es.store_calls, self.es.template_calls), ([], 0, 0))
        self.assertEqual(self.neo.statements, [])  # not even the schema is read
        self.assertEqual((result.elasticsearch_stored, result.neo4j_stored, result.stored_ids), (0, 0, []))
        self.assertEqual(result.chains_found, 3)
        self.assertTrue(all(outcome.statements > 0 for outcome in result.outcomes))

    async def test_it_counts_the_statements_a_real_run_executes(self):
        dry = await self.manager().run_pipeline(dry_run=True)
        real = await self.manager().run_pipeline()
        self.assertEqual([o.statements for o in dry.outcomes], [o.statements for o in real.outcomes])
        (transaction,) = self.chain_transactions()
        self.assertEqual(len(transaction.statements), real.outcomes[0].statements)

    async def test_it_still_finds_chains_that_cannot_be_expressed(self):
        self.es.buckets = three_chains()
        bad = chain_id(self.es.buckets[1])
        result = await self.manager(neo4j_transformer=FailingTransformer(bad)).run_pipeline(dry_run=True)
        self.assertEqual([o.ok for o in result.outcomes], [True, False, True])
        self.assertIn("cannot be expressed", result.outcomes[1].errors["transform"])


class Selection(PipelineCase):
    async def test_elasticsearch_can_be_left_out(self):
        result = await self.manager().run_pipeline(store_elasticsearch=False)
        self.assertEqual((self.es.stored, self.es.store_calls), ([], 0))
        self.assertEqual((result.elasticsearch_stored, result.neo4j_stored), (0, 1))
        self.assertTrue(result.ok)

    async def test_neo4j_can_be_left_out(self):
        result = await self.manager().run_pipeline(store_neo4j=False)
        self.assertEqual(self.neo.statements, [])  # not even the schema is read
        self.assertEqual(result.outcomes[0].statements, 0)
        self.assertEqual((result.elasticsearch_stored, result.neo4j_stored), (1, 0))
        self.assertTrue(result.ok)

    async def test_a_manager_that_does_not_use_neo4j_never_builds_a_client_for_it(self):
        manager = AsyncDataManager(es_client=self.es)
        with mock.patch.object(attack_chain_service, "Neo4jClient", side_effect=AssertionError("must not be built")):
            result = await manager.run_pipeline(store_neo4j=False)
        self.assertTrue(result.ok)

    async def test_with_nothing_to_store_to_the_chains_are_still_transformed(self):
        result = await self.manager().run_pipeline(store_elasticsearch=False, store_neo4j=False)
        self.assertTrue(result.ok)
        self.assertEqual(result.outcomes[0].events, 4)


class Transformation(PipelineCase):
    async def test_a_bucket_without_alerts_is_reported_and_the_others_still_run(self):
        first, _, last = three_chains()
        self.es.buckets = [first, {"key": "empty", "doc_count": 4}, last]
        result = await self.manager().run_pipeline()
        self.assertEqual([o.chain_id for o in result.outcomes], [chain_id(first), "chain-empty", chain_id(last)])  # bucket order
        broken = result.outcomes[1]
        self.assertIn("none of its alerts could be transformed", broken.errors["transform"])
        self.assertEqual([o.ok for o in result.outcomes], [True, False, True])
        self.assertEqual(result.chains_found, 3)
        self.assertEqual(result.stored_ids, [chain_id(first), chain_id(last)])
        self.assertFalse(result.ok)

    async def test_a_bucket_that_cannot_even_be_named_is_reported(self):
        self.es.buckets = [{"doc_count": 1}]
        result = await self.manager().run_pipeline()
        (outcome,) = result.outcomes
        self.assertEqual(outcome.chain_id, "unknown")
        self.assertTrue(outcome.errors["transform"].startswith("ValueError"))
        self.assertEqual(self.chain_transactions(), [])

    async def test_an_alert_that_cannot_be_transformed_is_left_out_with_a_warning(self):
        bucket = copy.deepcopy(self.es.buckets[0])
        bucket["alerts_in_chain"]["hits"]["hits"].append({"_id": "no-time", "_source": {}})
        self.es.buckets = [bucket]
        result = await self.manager().run_pipeline()
        self.assertTrue(result.ok)
        self.assertEqual(result.outcomes[0].events, 4)
        self.assertEqual(self.es.stored[0]["correlation"]["skipped_events"], 1)
        (warning,) = result.warnings
        self.assertIn("1 alert(s) could not be transformed", warning)

    async def test_a_chain_that_cannot_be_prepared_reaches_neither_store(self):
        self.es.buckets = three_chains()
        bad = chain_id(self.es.buckets[1])
        result = await self.manager(neo4j_transformer=FailingTransformer(bad)).run_pipeline()
        self.assertEqual([o.ok for o in result.outcomes], [True, False, True])
        self.assertEqual(list(result.outcomes[1].errors), ["transform"])
        self.assertEqual(self.es.store_calls, 2)
        self.assertNotIn(bad, [doc["chainId"] for doc in self.es.stored])
        self.assertEqual(len(self.chain_transactions(committed=True)), 2)

    async def test_a_truncated_chain_is_flagged(self):
        bucket = copy.deepcopy(self.es.buckets[0])
        bucket["correlation"]["truncated"] = True
        self.es.buckets = [bucket]
        result = await self.manager().run_pipeline()
        self.assertTrue(result.outcomes[0].truncated)
        self.assertTrue(self.es.stored[0]["truncated"])

    async def test_a_cut_short_scan_is_a_warning(self):
        self.es.scan = {"scanned": 10000, "truncated": True}
        result = await self.manager().run_pipeline()
        self.assertTrue(result.scan_truncated)
        self.assertTrue(result.ok)  # the chains found are fine; the operator has to know the window is incomplete
        (warning,) = result.warnings
        self.assertIn("safety cap", warning)


class FailureIsolation(PipelineCase):
    def setUp(self):
        super().setUp()
        self.es.buckets = three_chains()
        self.ids = [chain_id(bucket) for bucket in self.es.buckets]

    async def test_a_chain_neo4j_rejects_does_not_stop_the_others(self):
        self.reject_chain(self.ids[1], ClientError("Neo.ClientError.Statement.SyntaxError"))
        result = await self.manager().run_pipeline()
        self.assertEqual([o.ok for o in result.outcomes], [True, False, True])
        self.assertTrue(result.outcomes[1].errors["neo4j"].startswith("ClientError"))
        self.assertEqual((result.neo4j_stored, result.elasticsearch_stored), (2, 3))
        self.assertEqual(result.failures, [result.outcomes[1]])
        self.assertFalse(result.ok)
        # the refused chain was rolled back, the third one went through: nothing is left half-written
        self.assertEqual([t.committed for t in self.chain_transactions()], [True, False, True])

    async def test_a_chain_elasticsearch_refuses_does_not_stop_the_others(self):
        self.es.store_errors[self.ids[1]] = ChainStorageError("mapper_parsing_exception")
        result = await self.manager().run_pipeline()
        self.assertEqual([o.ok for o in result.outcomes], [True, False, True])
        self.assertEqual(result.outcomes[1].errors, {"elasticsearch": "mapper_parsing_exception"})
        self.assertEqual(result.stored_ids, [self.ids[0], self.ids[2]])
        self.assertEqual(result.neo4j_stored, 3)  # the stores are independent: Neo4j has the chain Elasticsearch refused
        self.assertEqual(self.es.store_calls, 3)

    async def test_an_unexpected_error_from_a_client_is_that_chains_failure_only(self):
        self.es.store_errors[self.ids[0]] = RuntimeError("boom")
        result = await self.manager().run_pipeline()
        self.assertEqual(result.outcomes[0].errors, {"elasticsearch": "RuntimeError: boom"})
        self.assertEqual(self.es.store_calls, 3)
        self.assertEqual(result.neo4j_stored, 3)

    async def test_a_cancelled_run_is_cancelled_not_recorded_as_a_failure(self):
        self.es.store_errors[self.ids[0]] = asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError):
            await self.manager().run_pipeline()

    async def test_neo4j_going_away_is_not_waited_for_again_for_every_chain(self):
        self.neo.failures = [ServiceUnavailable("connection refused")] * 20
        result = await self.manager(write_retries=1).run_pipeline(ensure_schema=False)
        self.assertEqual(self.neo.attempts, 2)  # one try and one retry, for the first chain only
        self.assertEqual(len(self.sleep.delays), 1)
        first, *rest = result.outcomes
        self.assertIn("2 attempt", first.errors["neo4j"])
        for outcome in rest:
            self.assertTrue(outcome.errors["neo4j"].startswith("skipped"))
        self.assertEqual(result.neo4j_stored, 0)
        self.assertEqual(result.elasticsearch_stored, 3)  # the other store is unaffected
        self.assertTrue(any("Neo4j stopped answering" in warning for warning in result.warnings))
        self.assertFalse(result.ok)

    async def test_a_neo4j_that_comes_back_within_the_retries_is_no_outage(self):
        self.neo.failures = [ServiceUnavailable("blip")]
        result = await self.manager(write_retries=2).run_pipeline(ensure_schema=False)
        self.assertTrue(result.ok)
        self.assertEqual(result.neo4j_stored, 3)
        self.assertEqual(len(self.sleep.delays), 1)
        self.assertEqual(result.warnings, [])

    async def test_elasticsearch_going_away_is_not_waited_for_again_for_every_chain(self):
        self.es.store_errors[self.ids[0]] = ChainStorageError("gave up after 4 attempts", transient=True)
        result = await self.manager().run_pipeline()
        self.assertEqual(self.es.store_calls, 1)
        first, *rest = result.outcomes
        self.assertEqual(first.errors, {"elasticsearch": "gave up after 4 attempts"})
        for outcome in rest:
            self.assertEqual(list(outcome.errors), ["elasticsearch"])
            self.assertTrue(outcome.errors["elasticsearch"].startswith("skipped"))
        self.assertEqual(result.neo4j_stored, 3)  # the other store is unaffected
        self.assertTrue(any("Elasticsearch stopped answering" in warning for warning in result.warnings))

    async def test_both_stores_down_leaves_a_report_not_an_exception(self):
        self.es.store_errors = {chain: ChainStorageError("down", transient=True) for chain in self.ids}
        self.neo.failures = [ServiceUnavailable("down")] * 20
        result = await self.manager().run_pipeline(ensure_schema=False)
        self.assertEqual(len(result.outcomes), 3)
        self.assertTrue(all(set(o.errors) == {"elasticsearch", "neo4j"} for o in result.outcomes))
        self.assertEqual((result.elasticsearch_stored, result.neo4j_stored), (0, 0))


class Lifecycle(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    async def test_injected_clients_stay_open(self):
        es, driver = FakeElastic(), FakeNeo4j()
        manager = AsyncDataManager(es_client=es, neo4j_client=Neo4jClient(driver, database=None))
        await manager.close()
        self.assertEqual((es.closed, driver.closed), (0, 0))

    async def test_clients_it_created_are_built_on_first_use_and_closed(self):
        built, es, driver = [], FakeElastic(), FakeNeo4j()

        def make_es():
            built.append("es")
            return es

        def make_neo():
            built.append("neo4j")
            return Neo4jClient(driver, database=None)

        with mock.patch.object(attack_chain_service, "ElasticSearchClient", make_es), mock.patch.object(
            attack_chain_service, "Neo4jClient", make_neo
        ):
            manager = AsyncDataManager()
            self.assertEqual(built, [])  # nothing is connected until it is needed
            self.assertIs(manager.es_client, es)
            self.assertIs(manager.es_client, es)
            manager.neo4j_client
            manager.neo4j_client
            self.assertEqual(built, ["es", "neo4j"])
            await manager.close()
            await manager.close()  # closing twice is harmless
        self.assertEqual((es.closed, driver.closed), (1, 1))

    async def test_a_client_that_fails_to_close_does_not_keep_the_other_open(self):
        class Broken:
            async def close(self):
                raise RuntimeError("socket already gone")

        driver = FakeNeo4j()
        with mock.patch.object(attack_chain_service, "ElasticSearchClient", Broken), mock.patch.object(
            attack_chain_service, "Neo4jClient", lambda: Neo4jClient(driver, database=None)
        ):
            manager = AsyncDataManager()
            manager.neo4j_client  # created first, so closed last: the failing one is closed before it
            manager.es_client
            await manager.close()
        self.assertEqual(driver.closed, 1)

    async def test_async_with_closes_what_it_created(self):
        driver = FakeNeo4j()
        with mock.patch.object(attack_chain_service, "Neo4jClient", lambda: Neo4jClient(driver, database=None)):
            async with AsyncDataManager(es_client=FakeElastic()) as manager:
                manager.neo4j_client
            self.assertEqual(driver.closed, 1)


class Check(PipelineCase):
    async def test_everything_in_order(self):
        self.neo.respond("count(n) AS count", [{"count": 3}])
        report = await self.manager().check("now-1d", "now", 25)
        self.assertTrue(report["ok"])
        self.assertTrue(report["elasticsearch"]["reachable"] and report["neo4j"]["reachable"])
        self.assertEqual(report["elasticsearch"]["alerts_in_window"], 7)
        self.assertEqual(self.es.count_calls, [("now-1d", "now", 25)])
        self.assertTrue(report["elasticsearch"]["template_installed"])
        self.assertEqual(report["neo4j"]["schema"]["status"], "healthy")
        self.assertEqual(set(report["neo4j"]["counts"].values()), {3})
        self.assertEqual(self.neo.verified, 1)
        self.assertEqual(json.loads(json.dumps(report)), report)

    async def test_an_unreachable_elasticsearch_does_not_hide_the_state_of_neo4j(self):
        self.es.health_answer = {"ok": False, "error": "ConnectionError: connection refused"}
        report = await self.manager().check()
        self.assertFalse(report["ok"])
        self.assertFalse(report["elasticsearch"]["reachable"])
        self.assertEqual(report["elasticsearch"]["error"], "ConnectionError: connection refused")
        self.assertNotIn("alerts_in_window", report["elasticsearch"])
        self.assertEqual(self.es.count_calls, [])
        self.assertTrue(report["neo4j"]["ok"])

    async def test_an_elasticsearch_client_that_cannot_be_built_is_reported_not_raised(self):
        class Broken:
            def __init__(self):
                raise ValueError("TLS options require scheme to be 'https'")

        client = Neo4jClient(self.neo, database=None, write_retries=0, sleep=self.sleep)
        with mock.patch.object(attack_chain_service, "ElasticSearchClient", Broken):
            report = await AsyncDataManager(neo4j_client=client).check()
        self.assertFalse(report["ok"])
        self.assertFalse(report["elasticsearch"]["reachable"])
        self.assertTrue(report["elasticsearch"]["error"].startswith("ValueError"))
        self.assertTrue(report["neo4j"]["ok"])  # the other service is still examined

    async def test_alert_indices_that_cannot_be_read_make_elasticsearch_not_ok(self):
        self.es.count_error = RuntimeError("security_exception: no read privilege")
        report = await self.manager().check()
        self.assertFalse(report["ok"])
        self.assertTrue(report["elasticsearch"]["reachable"])  # it answered; it is the alert indices that cannot be used
        self.assertFalse(report["elasticsearch"]["ok"])
        self.assertIn("cannot be read", report["elasticsearch"]["error"])
        self.assertIn("no read privilege", report["elasticsearch"]["error"])

    async def test_a_template_lookup_that_fails_is_not_fatal(self):
        self.es.template_lookup_error = RuntimeError("forbidden")
        report = await self.manager().check()
        self.assertTrue(report["ok"])
        self.assertIsNone(report["elasticsearch"]["template_installed"])

    async def test_an_unreachable_neo4j_is_reported_and_not_queried_further(self):
        self.neo.verify_error = ServiceUnavailable("no route to host")
        report = await self.manager().check()
        self.assertFalse(report["ok"])
        self.assertFalse(report["neo4j"]["ok"])
        self.assertFalse(report["neo4j"]["reachable"])
        self.assertTrue(report["neo4j"]["error"].startswith("ServiceUnavailable"))
        self.assertTrue(report["elasticsearch"]["ok"])
        self.assertEqual(self.neo.statements, [])

    async def test_a_schema_that_cannot_be_read_is_not_ok(self):
        self.neo.fail_statement("SHOW CONSTRAINTS", ClientError("not authorized"))
        report = await self.manager().check()
        self.assertFalse(report["neo4j"]["ok"])
        self.assertTrue(report["neo4j"]["reachable"])  # the server answered; its schema could not be read
        self.assertEqual(report["neo4j"]["schema"]["status"], "error")
        self.assertIn("schema check failed", report["neo4j"]["error"])

    async def test_an_incomplete_schema_is_reported_not_called_an_error(self):
        self.neo = FakeNeo4j()
        report = await self.manager().check()
        self.assertTrue(report["neo4j"]["ok"])
        self.assertEqual(report["neo4j"]["schema"]["status"], "incomplete")


class Queries(PipelineCase):
    async def test_no_chain_yet_is_an_empty_sample(self):
        self.assertEqual(await self.manager().get_sample_attack_chain(), {})
        self.assertEqual(self.neo.statements[0][1]["minSize"], 3)

    async def test_the_minimum_size_is_passed_on(self):
        await self.manager().get_sample_attack_chain(min_size=5)
        self.assertEqual(self.neo.statements[0][1]["minSize"], 5)

    async def test_the_schema_status(self):
        self.assertEqual((await self.manager().get_schema_status())["status"], "healthy")


class Contract(PipelineCase):
    """The manager calls the real client class the way it is declared (checked by an autospec)."""

    async def test_the_arguments_match_the_real_elasticsearch_client(self):
        es = mock.create_autospec(ElasticSearchClient, instance=True)
        es.fetch_attack_chains.return_value = {
            "aggregations": {"attack_chains": {"buckets": self.es.buckets}},
            "scan": {"scanned": 4, "truncated": False},
            "correlation_stats": {},
        }
        es.store_standardized_chain.side_effect = lambda chain, *args, **kwargs: chain["chainId"]
        es.ensure_target_template.return_value = {"name": "t"}
        es.health.return_value = {"ok": True}
        es.count_alerts.return_value = 4
        es.template_exists.return_value = True
        manager = AsyncDataManager(es_client=es, neo4j_client=Neo4jClient(self.neo, database=None, write_retries=0))

        result = await manager.run_pipeline("now-1h", "now", 10, 5, 7)
        report = await manager.check("now-1h", "now", 10)

        self.assertTrue(result.ok)
        self.assertTrue(report["ok"])
        es.fetch_attack_chains.assert_awaited_once_with(
            time_gte="now-1h", time_lte="now", min_risk_score=10, max_chains=5, max_chain_size=7
        )
        es.count_alerts.assert_awaited_once_with("now-1h", "now", 10)


class FakeFidelity(unittest.TestCase):
    """The hand-written fake has to stay a faithful stand-in for the real client."""

    METHODS = ("fetch_attack_chains", "ensure_target_template", "template_exists", "template_name", "health", "count_alerts", "close")

    def test_the_fake_has_the_signatures_of_the_real_client(self):
        for name in self.METHODS:
            real, fake = getattr(ElasticSearchClient, name), getattr(FakeElastic, name)
            skip = 0 if isinstance(inspect.getattr_static(ElasticSearchClient, name), staticmethod) else 1  # self
            self.assertEqual(list(inspect.signature(fake).parameters)[skip:], list(inspect.signature(real).parameters)[skip:], name)
            self.assertEqual(inspect.iscoroutinefunction(fake), inspect.iscoroutinefunction(real), name)

    def test_storing_takes_the_chain_as_its_first_argument(self):
        real = list(inspect.signature(ElasticSearchClient.store_standardized_chain).parameters)[1]
        fake = list(inspect.signature(FakeElastic.store_standardized_chain).parameters)[1]
        self.assertEqual(fake, real)
        self.assertTrue(inspect.iscoroutinefunction(ElasticSearchClient.store_standardized_chain))


class Reporting(unittest.TestCase):
    def test_an_outcome_without_errors_is_ok(self):
        outcome = ChainOutcome("chain-1", events=3, elasticsearch_id="chain-1", neo4j_stored=True, statements=12)
        self.assertTrue(outcome.ok)
        self.assertEqual(
            outcome.to_dict(),
            {"chainId": "chain-1", "events": 3, "truncated": False, "elasticsearchId": "chain-1",
             "neo4jStored": True, "statements": 12, "errors": {}},
        )

    def test_a_result_counts_what_its_outcomes_say(self):
        outcomes = [
            ChainOutcome("a", elasticsearch_id="a", neo4j_stored=True),
            ChainOutcome("b", elasticsearch_id="b", errors={"neo4j": "refused"}),
            ChainOutcome("c", errors={"transform": "no alerts"}),
        ]
        result = PipelineResult(outcomes=outcomes, chains_found=3)
        self.assertEqual(result.stored_ids, ["a", "b"])
        self.assertEqual((result.elasticsearch_stored, result.neo4j_stored), (2, 1))
        self.assertEqual(result.failures, outcomes[1:])
        self.assertFalse(result.ok)
        report = result.to_dict()
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertFalse(report["ok"])

    def test_a_result_without_outcomes_is_ok(self):
        self.assertTrue(PipelineResult().ok)

    def test_the_errors_of_the_report_are_copies(self):
        outcome = ChainOutcome("a", errors={"neo4j": "x"})
        outcome.to_dict()["errors"]["neo4j"] = "changed"
        self.assertEqual(outcome.errors["neo4j"], "x")


if __name__ == "__main__":
    unittest.main()
