"""Tests for ``db/schema.py``: the statements it generates, creation and the status check."""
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
from cyber_attack_chain.config.constants import NodeLabel  # noqa: E402
from cyber_attack_chain.db.schema import Neo4jSchemaManager as Schema  # noqa: E402
from cyber_attack_chain.tests.fakes import FakeNeo4j, schema_rows as database_rows  # noqa: E402

CONSTRAINT_SQL = re.compile(
    r"^CREATE CONSTRAINT (\w+) IF NOT EXISTS FOR \(n:(\w+)\) REQUIRE n\.`(\w+)` IS UNIQUE$"
)
INDEX_SQL = re.compile(r"^CREATE INDEX (\w+) IF NOT EXISTS FOR \(n:(\w+)\) ON \(n\.`(\w+)`\)$")


class SchemaCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.fake = FakeNeo4j()
        self.client = Neo4jClient(self.fake, database=None, write_retries=0)

    def serve(self, indexes, constraints):
        self.fake.respond("SHOW INDEXES", indexes)
        self.fake.respond("SHOW CONSTRAINTS", constraints)


class Statements(unittest.TestCase):
    def test_every_constraint_is_a_unique_idempotent_statement(self):
        queries = Schema.get_create_constraint_queries()
        self.assertEqual(len(queries), len(Schema.CONSTRAINTS))
        for query, (label, prop, name) in zip(queries, Schema.CONSTRAINTS):
            match = CONSTRAINT_SQL.match(query)
            self.assertIsNotNone(match, query)
            self.assertEqual(match.groups(), (name, label, prop))

    def test_every_index_is_an_idempotent_statement(self):
        queries = Schema.get_create_index_queries()
        self.assertEqual(len(queries), len(Schema.INDEXES))
        for query, (label, prop, name) in zip(queries, Schema.INDEXES):
            match = INDEX_SQL.match(query)
            self.assertIsNotNone(match, query)
            self.assertEqual(match.groups(), (name, label, prop))

    def test_names_are_unique_across_constraints_and_indexes(self):
        names = [name for _, _, name in (*Schema.CONSTRAINTS, *Schema.INDEXES)]
        self.assertEqual(len(names), len(set(names)))

    def test_no_index_duplicates_what_a_constraint_already_indexes(self):
        constrained = {(label, prop) for label, prop, _ in Schema.CONSTRAINTS}
        indexed = [(label, prop) for label, prop, _ in Schema.INDEXES]
        self.assertEqual(constrained & set(indexed), set())
        self.assertEqual(len(indexed), len(set(indexed)))
        self.assertNotIn("id", {prop for _, prop in indexed})

    def test_every_label_is_a_known_node_label(self):
        known = {value for key, value in vars(NodeLabel).items() if key.isupper()}
        for label, _, _ in (*Schema.CONSTRAINTS, *Schema.INDEXES):
            self.assertIn(label, known)

    def test_every_graph_entity_has_an_id_constraint(self):
        constrained = {label for label, prop, _ in Schema.CONSTRAINTS if prop == "id"}
        for label in (
            NodeLabel.LOG_EVENT, NodeLabel.HOST, NodeLabel.PROCESS, NodeLabel.USER, NodeLabel.FILE,
            NodeLabel.NETWORK_FLOW, NodeLabel.ATTACK_CHAIN, NodeLabel.TECHNIQUE, NodeLabel.TACTIC,
        ):
            self.assertIn(label, constrained)

    def test_names_that_earlier_versions_used_are_kept(self):
        names = {name for _, _, name in Schema.CONSTRAINTS}
        for legacy in ("constraint_logevent_id_unique", "constraint_host_id_unique", "constraint_technique_id_unique"):
            self.assertIn(legacy, names)

    def test_something_that_is_not_an_identifier_is_refused(self):
        original = list(Schema.INDEXES)
        try:
            Schema.INDEXES.append(("Host", "name`) DETACH DELETE (n", "evil"))
            with self.assertRaises(ValueError):
                Schema.get_create_index_queries()
        finally:
            Schema.INDEXES[:] = original


class Initialization(SchemaCase):
    async def test_constraints_come_first_and_each_statement_runs_on_its_own(self):
        result = await Schema.initialize_schema(self.client)
        run = [q for q, _ in self.fake.statements]
        self.assertEqual(run[: len(Schema.CONSTRAINTS)], Schema.get_create_constraint_queries())
        self.assertEqual(run[len(Schema.CONSTRAINTS):], Schema.get_create_index_queries())
        self.assertEqual(len(self.fake.transactions), len(run))  # schema changes never share a transaction
        self.assertEqual(result["constraints_created"], len(Schema.CONSTRAINTS))
        self.assertEqual(result["indexes_created"], len(Schema.INDEXES))
        self.assertEqual(result["failures"], [])

    async def test_a_failing_statement_is_reported_and_the_rest_still_run(self):
        self.fake.fail_statement("constraint_host_id_unique", ClientError("permission denied"))
        self.fake.fail_statement("idx_file_name", ClientError("boom"))
        with self.assertLogs("cyber_attack_chain.db.schema", "ERROR"):
            result = await Schema.initialize_schema(self.client)
        self.assertEqual(result["constraints_created"], len(Schema.CONSTRAINTS) - 1)
        self.assertEqual(result["indexes_created"], len(Schema.INDEXES) - 1)
        self.assertEqual([(f["kind"], f["name"]) for f in result["failures"]], [("constraint", "constraint_host_id_unique"), ("index", "idx_file_name")])
        self.assertIn("permission denied", result["failures"][0]["error"])
        self.assertEqual(len(self.fake.statements), len(Schema.CONSTRAINTS) + len(Schema.INDEXES))

    async def test_a_plain_index_blocking_a_constraint_gets_a_hint(self):
        self.fake.fail_statement(
            "constraint_host_id_unique",
            ClientError("There already exists an index (:Host {id}). A constraint cannot be created until the index has been dropped."),
        )
        with self.assertLogs("cyber_attack_chain.db.schema", "ERROR"):
            result = await Schema.initialize_schema(self.client)
        self.assertIn("DROP INDEX", result["failures"][0]["hint"])

    async def test_running_it_twice_is_harmless(self):
        await Schema.initialize_schema(self.client)
        second = await Schema.initialize_schema(self.client)
        self.assertEqual(second["failures"], [])
        self.assertTrue(all("IF NOT EXISTS" in q for q, _ in self.fake.statements))


class Status(SchemaCase):
    async def test_a_complete_online_schema_is_healthy(self):
        self.serve(*database_rows())
        status = await Schema.check_schema_status(self.client)
        self.assertEqual(status["status"], "healthy")
        self.assertEqual((status["total_indexes"], status["total_constraints"]), (len(Schema.INDEXES), len(Schema.CONSTRAINTS)))
        self.assertEqual((status["missing_indexes"], status["missing_constraints"], status["not_online"]), ([], [], []))
        self.assertEqual({"name", "label", "property", "state"}, set(status["indexes"][0]))
        self.assertEqual({"name", "label", "property"}, set(status["constraints"][0]))

    async def test_missing_objects_are_named(self):
        self.serve(*database_rows(skip_constraint="constraint_tactic_id_unique", skip_index="idx_file_sha256"))
        status = await Schema.check_schema_status(self.client)
        self.assertEqual(status["status"], "incomplete")
        self.assertEqual(status["missing_constraints"], ["constraint_tactic_id_unique"])
        self.assertEqual(status["missing_indexes"], ["idx_file_sha256"])
        self.assertEqual(status["total_constraints"], len(Schema.CONSTRAINTS) - 1)

    async def test_an_index_still_building_is_not_healthy(self):
        self.serve(*database_rows(index_state="POPULATING"))
        status = await Schema.check_schema_status(self.client)
        self.assertEqual(status["status"], "incomplete")
        self.assertEqual(len(status["not_online"]), len(Schema.INDEXES))

    async def test_an_empty_database_misses_everything(self):
        self.serve([], [])
        status = await Schema.check_schema_status(self.client)
        self.assertEqual(status["status"], "incomplete")
        self.assertEqual(len(status["missing_constraints"]), len(Schema.CONSTRAINTS))
        self.assertEqual(len(status["missing_indexes"]), len(Schema.INDEXES))

    async def test_a_constraint_under_another_name_counts(self):
        indexes, constraints = database_rows()
        for row in constraints:
            row["name"] = "made_by_hand_" + row["name"]
        self.serve(indexes, constraints)
        self.assertEqual((await Schema.check_schema_status(self.client))["status"], "healthy")

    async def test_only_uniqueness_constraints_count(self):
        self.serve(*database_rows(unique_type="NODE_PROPERTY_EXISTENCE"))
        status = await Schema.check_schema_status(self.client)
        self.assertEqual(len(status["missing_constraints"]), len(Schema.CONSTRAINTS))

    async def test_other_index_types_do_not_stand_in_for_a_plain_index(self):
        indexes, constraints = database_rows()
        for row in indexes:
            if row["name"] == "idx_file_path":
                row["type"] = "TEXT"
        self.serve(indexes, constraints)
        self.assertEqual((await Schema.check_schema_status(self.client))["missing_indexes"], ["idx_file_path"])

    async def test_unrelated_and_multi_property_objects_are_ignored(self):
        indexes, constraints = database_rows()
        indexes.append({"name": "other_app", "labelsOrTypes": ["Host", "Other"], "properties": ["hostname", "x"], "type": "RANGE", "state": "ONLINE"})
        constraints.append({"name": "composite", "type": "UNIQUENESS", "labelsOrTypes": ["Host"], "properties": ["a", "b"], "entityType": "NODE"})
        self.serve(indexes, constraints)
        status = await Schema.check_schema_status(self.client)
        self.assertEqual(status["status"], "healthy")

    async def test_a_failing_check_reports_an_error_instead_of_raising(self):
        self.fake.fail_statement("SHOW INDEXES", ClientError("permission denied"))
        with self.assertLogs("cyber_attack_chain.db.schema", "ERROR"):
            status = await Schema.check_schema_status(self.client)
        self.assertEqual(status["status"], "error")
        self.assertIn("permission denied", status["error"])
        self.assertEqual(status["expected_indexes"], len(Schema.INDEXES))


if __name__ == "__main__":
    unittest.main()
