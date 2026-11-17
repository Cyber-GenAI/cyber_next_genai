import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Settings require credentials; give the test run harmless ones before the project is imported.
for _name, _value in (
    ("ELASTIC_HOST", "https://es.test:9200"),
    ("ELASTIC_USER", "test"),
    ("ELASTIC_PASSWORD", "test"),
    ("NEO4J_PASSWORD", "test"),
):
    os.environ.setdefault(_name, _value)

from elasticsearch.exceptions import ApiError, TransportError  # noqa: E402
from pydantic import SecretStr  # noqa: E402

from cyber_attack_chain.clients import elastic_client as client_module  # noqa: E402
from cyber_attack_chain.clients.elastic_client import (  # noqa: E402
    ChainStorageError,
    ElasticSearchClient,
    ElasticSyncClient,
)
from cyber_attack_chain.config import settings as settings_module  # noqa: E402
from cyber_attack_chain.tests.factories import T0, make_alert, minutes  # noqa: E402

settings = settings_module.settings


def api_error(status: int) -> ApiError:
    """An ApiError with a given HTTP status, independent of the client library's constructor."""
    cls = type(
        "FakeApiError",
        (ApiError,),
        {
            "meta": type("Meta", (), {"status": status})(),
            "__init__": lambda self: Exception.__init__(self, f"HTTP {status}"),
            "__str__": lambda self: f"HTTP {status}",
        },
    )
    return cls()


def page_of(*doc_ids, start=0):
    """Hits as Elasticsearch returns them: with the ``sort`` values used for search_after."""
    hits = []
    for offset, doc_id in enumerate(doc_ids):
        hit = make_alert(doc_id, T0 + minutes(start + offset))
        hit["sort"] = [1_759_000_000_000 + (start + offset) * 60_000, start + offset]
        hits.append(hit)
    return hits


class FakeIndices:
    """The ``client.indices`` namespace: index templates."""

    def __init__(self):
        self.put_calls = []
        self.put_error = None
        self.templates = set()

    async def put_index_template(self, **kwargs):
        self.put_calls.append(copy.deepcopy(kwargs))
        if self.put_error:
            raise self.put_error
        self.templates.add(kwargs["name"])
        return {"acknowledged": True}

    async def exists_index_template(self, name):
        return name in self.templates


class FakeES:
    def __init__(self, pages=(), index_outcomes=()):
        self.pages = list(pages)
        self.index_outcomes = list(index_outcomes)
        self.requests, self.opened, self.closed, self.index_calls = [], [], [], []
        self.search_error = None
        self.indices = FakeIndices()
        self.info_result = {"cluster_name": "lab", "version": {"number": "8.17.1"}}
        self.info_error = None
        self.count_calls = []
        self.count_result = {"count": 42}

    async def info(self):
        if self.info_error:
            raise self.info_error
        return self.info_result

    async def count(self, **kwargs):
        self.count_calls.append(copy.deepcopy(kwargs))
        return self.count_result

    async def open_point_in_time(self, index, keep_alive):
        self.opened.append((index, keep_alive))
        return {"id": "pit-1"}

    async def search(self, body):
        self.requests.append(copy.deepcopy(body))
        if self.search_error:
            raise self.search_error
        page = self.pages.pop(0) if self.pages else []
        return {"pit_id": f"pit-{len(self.requests) + 1}", "hits": {"hits": page}}

    async def close_point_in_time(self, id):
        self.closed.append(id)

    async def index(self, **kwargs):
        self.index_calls.append(kwargs)
        outcome = self.index_outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    async def close(self):
        return None


class ElasticClientTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = ElasticSearchClient()
        self._real = self.client.client
        self.fake = FakeES()
        self.client.client = self.fake

    async def asyncTearDown(self):
        await self._real.close()


class QueryBuilding(unittest.TestCase):
    def setUp(self):
        self.query = ElasticSearchClient.build_alert_query("now-1d", "now", 21)

    def test_filters_time_status_risk_and_requires_a_host(self):
        flat = json.dumps(self.query)
        self.assertIn('"gte": "now-1d"', flat)
        self.assertIn('"kibana.alert.workflow_status": ["open", "acknowledged"]', flat)
        self.assertIn('"kibana.alert.risk_score": {"gte": 21}', flat)
        host_clause = self.query["bool"]["filter"][3]["bool"]
        self.assertEqual(host_clause["minimum_should_match"], 1)
        self.assertEqual(
            host_clause["should"], [{"exists": {"field": "host.id"}}, {"exists": {"field": "host.name"}}]
        )

    def test_ancestor_field_is_no_longer_part_of_the_query(self):
        self.assertNotIn("kibana.alert.ancestors.id", json.dumps(self.query))

    def test_building_block_alerts_are_excluded(self):
        self.assertEqual(
            self.query["bool"]["must_not"], [{"exists": {"field": "kibana.alert.building_block_type"}}]
        )

    def test_source_fields_cover_correlation_entities(self):
        fields = set(ElasticSearchClient._get_source_fields())
        required = {
            "kibana.alert.original_time", "host.id", "host.name", "host.ip", "user.name",
            "process.entity_id", "process.parent.entity_id", "process.Ext.ancestry",
            "source.ip", "destination.ip", "kibana.alert.rule.threat.*",
        }
        self.assertEqual(required - fields, set())

    def test_source_fields_cover_everything_the_transformer_reads(self):
        """A field the transformer reads but the query does not fetch would silently stay empty."""
        import re

        from cyber_attack_chain.correlation import chain_correlator
        from cyber_attack_chain.transformers import elastic_to_sepses
        from cyber_attack_chain.utils import alert_fields

        read = set()
        for module in (elastic_to_sepses, chain_correlator, alert_fields):
            text = Path(module.__file__).read_text(encoding="utf-8")
            read |= set(re.findall(r'\b_?dig\(\s*(?:source|bucket)\s*,\s*f?"([\w.@]+)"', text))
        read |= {f"file.hash.{name}" for name in ("md5", "sha1", "sha256")}  # built with an f-string
        read = {path for path in read if not path.startswith("alerts_in_chain")}
        fetched = set(ElasticSearchClient._get_source_fields())

        def covered(path):
            return path in fetched or any(
                field.endswith(".*") and path.startswith(field[:-1]) for field in fetched
            )

        self.assertEqual(sorted(p for p in read if not covered(p)), [])
        self.assertGreater(len(read), 20)  # the pattern still finds the reads


class Retrieval(ElasticClientTestCase):
    async def test_paginates_with_pit_and_search_after(self):
        p1, p2, p3 = page_of("a", "b"), page_of("c", "d", start=2), page_of("e", start=4)
        self.fake.pages = [p1, p2, p3]
        hits, info = await self.client.fetch_alerts("now-1d", "now", 0, page_size=2)

        self.assertEqual([h["_id"] for h in hits], list("abcde"))
        self.assertEqual(info, {"scanned": 5, "pages": 3, "truncated": False})
        self.assertNotIn("search_after", self.fake.requests[0])
        self.assertEqual(self.fake.requests[1]["search_after"], p1[-1]["sort"])
        self.assertEqual(self.fake.requests[2]["search_after"], p2[-1]["sort"])
        # the pit id returned by each page is used for the next one, and the last is closed
        self.assertEqual([r["pit"]["id"] for r in self.fake.requests], ["pit-1", "pit-2", "pit-3"])
        self.assertEqual(self.fake.closed, ["pit-4"])
        self.assertEqual(len(self.fake.opened), 1)
        self.assertEqual(self.fake.requests[0]["sort"], [{"@timestamp": "asc"}, {"_shard_doc": "asc"}])
        self.assertNotIn("aggs", self.fake.requests[0])

    async def test_a_full_last_page_ends_on_the_following_empty_page(self):
        self.fake.pages = [page_of("a", "b"), page_of("c", "d", start=2)]
        hits, info = await self.client.fetch_alerts("now-1d", "now", 0, page_size=2)
        self.assertEqual((len(hits), len(self.fake.requests)), (4, 3))

    async def test_safety_cap_stops_the_scan_and_says_so(self):
        self.fake.pages = [page_of("a", "b"), page_of("c", "d", start=2), page_of("e", "f", start=4)]
        hits, info = await self.client.fetch_alerts("now-1d", "now", 0, page_size=2, max_alerts=3)
        self.assertEqual([h["_id"] for h in hits], ["a", "b", "c"])  # the cap is never exceeded
        self.assertTrue(info["truncated"])
        self.assertEqual(len(self.fake.requests), 2)
        # the last request asks for one hit more than the cap leaves room for
        self.assertEqual([r["size"] for r in self.fake.requests], [2, 2])

    async def test_a_scan_that_ends_exactly_at_the_cap_is_not_reported_as_truncated(self):
        self.fake.pages = [page_of("a", "b"), []]
        hits, info = await self.client.fetch_alerts("now-1d", "now", 0, page_size=2, max_alerts=2)
        self.assertEqual((len(hits), info["truncated"]), (2, False))
        self.assertEqual([r["size"] for r in self.fake.requests], [2, 1])  # the probe asks for one hit

    async def test_one_more_hit_beyond_the_cap_is_detected_and_dropped(self):
        self.fake.pages = [page_of("a", "b"), page_of("c", start=2)]
        hits, info = await self.client.fetch_alerts("now-1d", "now", 0, page_size=2, max_alerts=2)
        self.assertEqual(([h["_id"] for h in hits], info["truncated"]), (["a", "b"], True))

    async def test_truncation_is_visible_on_every_returned_bucket(self):
        self.fake.pages = [page_of("a", "b", "c", "d")]  # one hit more than the cap of 3
        self.client._max_alerts = 3
        response = await self.client.fetch_attack_chains("now-1d", "now", 0)
        self.assertTrue(response["scan"]["truncated"])
        buckets = response["aggregations"]["attack_chains"]["buckets"]
        self.assertTrue(buckets)
        self.assertTrue(all(b["correlation"]["scan_truncated"] for b in buckets))

    async def test_point_in_time_is_closed_when_a_search_fails(self):
        self.fake.search_error = api_error(400)
        with self.assertRaises(ApiError):
            await self.client.fetch_alerts("now-1d", "now", 0)
        self.assertEqual(self.fake.closed, ["pit-1"])

    async def test_explicit_zero_risk_is_not_replaced_by_the_default(self):
        self.fake.pages = [[]]
        await self.client.fetch_alerts("now-1d", "now", 0)
        flat = json.dumps(self.fake.requests[0]["query"])
        self.assertIn('"kibana.alert.risk_score": {"gte": 0}', flat)

    async def test_fetch_attack_chains_keeps_the_legacy_aggregation_shape(self):
        hits = page_of("a", "b", "c")
        self.fake.pages = [hits]
        response = await self.client.fetch_attack_chains("now-1d", "now", 0, max_chains=5, max_chain_size=5)
        buckets = response["aggregations"]["attack_chains"]["buckets"]
        self.assertEqual(len(buckets), 1)
        self.assertEqual([h["_id"] for h in buckets[0]["alerts_in_chain"]["hits"]["hits"]], ["a", "b", "c"])
        self.assertEqual(response["correlation_stats"]["returned"], 1)
        self.assertEqual(response["scan"]["scanned"], 3)

    async def test_buckets_feed_the_existing_transformer(self):
        from cyber_attack_chain.transformers.elastic_to_sepses import ElasticToSEPSesTransformer

        self.fake.pages = [page_of("a", "b", "c")]
        response = await self.client.fetch_attack_chains("now-1d", "now", 0)
        bucket = response["aggregations"]["attack_chains"]["buckets"][0]

        chain = ElasticToSEPSesTransformer().transform_attack_chain(bucket)
        self.assertEqual(chain.chain_id, f"chain-{bucket['key']}")
        self.assertEqual(chain.size, 3)
        self.assertEqual([e.id.rsplit("/", 1)[-1] for e in chain.log_events], ["a", "b", "c"])


class Storage(ElasticClientTestCase):
    CHAIN = {"chainId": "chain-1", "size": 2}

    async def test_transient_failures_are_retried_until_success(self):
        self.fake.index_outcomes = [TransportError("reset"), api_error(503), {"_id": "chain-1"}]
        doc_id = await self.client.store_standardized_chain(self.CHAIN, retry_delay=0.0)
        self.assertEqual(doc_id, "chain-1")
        self.assertEqual(len(self.fake.index_calls), 3)
        self.assertEqual(self.fake.index_calls[0]["id"], "chain-1")  # idempotent upsert

    async def test_overload_and_gateway_statuses_are_retried(self):
        for status in (429, 502, 503, 504):
            self.fake.index_outcomes = [api_error(status), {"_id": "chain-1"}]
            doc_id = await self.client.store_standardized_chain(self.CHAIN, retry_delay=0.0)
            self.assertEqual(doc_id, "chain-1", status)

    async def test_certificate_errors_are_not_retried(self):
        class TlsError(TransportError):  # stands in for elastic_transport.TlsError
            pass

        self.fake.index_outcomes = [TlsError("bad certificate")]
        with mock.patch.object(client_module, "_TlsError", TlsError):
            with self.assertRaises(ChainStorageError) as ctx:
                await self.client.store_standardized_chain(self.CHAIN, retry_delay=0.0)
        self.assertIn("Non-retryable", str(ctx.exception))
        self.assertEqual(len(self.fake.index_calls), 1)

    async def test_documents_that_cannot_be_serialised_are_not_retried(self):
        class SerializationError(TransportError):  # stands in for elastic_transport.SerializationError
            pass

        self.fake.index_outcomes = [SerializationError("not JSON serializable")]
        with mock.patch.object(client_module, "_SerializationError", SerializationError):
            with self.assertRaises(ChainStorageError) as ctx:
                await self.client.store_standardized_chain(self.CHAIN, retry_delay=0.0)
        self.assertIn("Non-retryable", str(ctx.exception))
        self.assertFalse(ctx.exception.transient)  # it must not stop the remaining chains from being tried
        self.assertEqual(len(self.fake.index_calls), 1)

    async def test_index_request_carries_refresh_and_pipeline(self):
        self.fake.index_outcomes = [{"_id": "chain-1"}, {"_id": "chain-1"}]
        await self.client.store_standardized_chain(self.CHAIN)
        await self.client.store_standardized_chain(self.CHAIN, refresh=True, pipeline="enrich")
        first, second = self.fake.index_calls
        self.assertEqual((first["refresh"], "pipeline" in first), (False, False))
        self.assertEqual((second["refresh"], second["pipeline"]), (True, "enrich"))
        self.assertEqual(first["document"], self.CHAIN)

    async def test_client_errors_fail_fast(self):
        self.fake.index_outcomes = [api_error(400)]
        with self.assertRaises(ChainStorageError) as ctx:
            await self.client.store_standardized_chain(self.CHAIN, retry_delay=0.0)
        self.assertIn("Non-retryable", str(ctx.exception))
        self.assertEqual(len(self.fake.index_calls), 1)

    async def test_retries_are_bounded(self):
        self.fake.index_outcomes = [TransportError("down")] * 3
        with self.assertRaises(ChainStorageError) as ctx:
            await self.client.store_standardized_chain(self.CHAIN, max_retries=2, retry_delay=0.0)
        self.assertIn("3 attempts", str(ctx.exception))
        self.assertEqual(len(self.fake.index_calls), 3)

    async def test_invalid_documents_are_rejected_before_any_request(self):
        for bad in (None, {}, ["not", "a", "dict"]):
            with self.assertRaises(ValueError):
                await self.client.store_standardized_chain(bad)
        self.assertEqual(self.fake.index_calls, [])

    def test_transient_classification(self):
        is_transient = ElasticSearchClient._is_transient
        self.assertTrue(all(is_transient(e) for e in (TransportError("x"), api_error(429), api_error(503))))
        self.assertFalse(any(is_transient(e) for e in (api_error(400), api_error(404), ValueError("x"))))


class ConnectionArguments(unittest.TestCase):
    """What ``_client_kwargs`` hands to the Elasticsearch library, from the settings."""

    def kwargs(self, **overrides):
        patches = [mock.patch.object(settings, name, value) for name, value in overrides.items()]
        for patch in patches:
            patch.start()
        try:
            return client_module._client_kwargs()
        finally:
            for patch in reversed(patches):
                patch.stop()

    def test_user_and_password_by_default_with_the_reverse_proxy_prefix(self):
        kwargs = self.kwargs(ELASTIC_USER="alice", ELASTIC_PASSWORD=SecretStr("s3cret"), ELASTIC_API_KEY=None)
        self.assertEqual(kwargs["hosts"], "https://es.test:9200/elastic")
        self.assertEqual(kwargs["basic_auth"], ("alice", "s3cret"))  # the plain text, not a SecretStr
        self.assertNotIn("api_key", kwargs)
        self.assertTrue(kwargs["verify_certs"])

    def test_the_port_is_always_spelled_out(self):
        # elastic-transport accepts a host URL without a port only for https; for http it raises on first use
        for host, expected in (
            ("http://es.test", "http://es.test:80/elastic"),
            ("https://es.test", "https://es.test:443/elastic"),
            ("http://es.test:9200", "http://es.test:9200/elastic"),
            ("http://[::1]", "http://[::1]:80/elastic"),
            ("https://[2001:db8::1]:9243", "https://[2001:db8::1]:9243/elastic"),
        ):
            with self.subTest(host=host):
                self.assertEqual(self.kwargs(ELASTIC_HOST=host)["hosts"], expected)
        # no prefix (what "/" normalises to): the path of the host URL is kept
        self.assertEqual(self.kwargs(ELASTIC_HOST="https://proxy.test/es", ELASTIC_PATH_PREFIX="")["hosts"], "https://proxy.test:443/es")

    def test_an_api_key_wins_over_a_password(self):
        kwargs = self.kwargs(ELASTIC_API_KEY=SecretStr("key-123"))
        self.assertEqual(kwargs["api_key"], "key-123")
        self.assertNotIn("basic_auth", kwargs)

    def test_no_prefix_means_the_host_as_it_is(self):
        self.assertEqual(self.kwargs(ELASTIC_PATH_PREFIX="")["hosts"], "https://es.test:9200")

    def test_timeouts_and_retries_come_from_the_settings(self):
        kwargs = self.kwargs(ELASTIC_REQUEST_TIMEOUT=77, ELASTIC_MAX_RETRIES=6)
        self.assertEqual((kwargs["request_timeout"], kwargs["max_retries"]), (77, 6))
        self.assertTrue(kwargs["retry_on_timeout"])

    def test_disabled_verification_is_passed_on_and_warned_about(self):
        with self.assertLogs(client_module.logger, "WARNING") as logs:
            kwargs = self.kwargs(ELASTIC_VERIFY_CERTS=False)
        self.assertFalse(kwargs["verify_certs"])
        self.assertIn("DISABLED", logs.output[0])

    def test_a_ca_bundle_is_passed_as_text(self):
        with tempfile.TemporaryDirectory() as directory:
            bundle = Path(directory) / "ca.pem"
            bundle.write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
            kwargs = self.kwargs(ELASTIC_CA_CERTS=bundle)
        self.assertEqual(kwargs["ca_certs"], str(bundle))
        self.assertNotIn("ca_certs", self.kwargs(ELASTIC_CA_CERTS=None))


class TemplateAndHealth(ElasticClientTestCase):
    async def test_the_template_covers_the_target_indices_and_types_what_is_queried(self):
        body = ElasticSearchClient.build_target_template()
        self.assertEqual(body["index_patterns"], ["attack-chains", "attack-chains-*"])
        mappings = body["template"]["mappings"]
        properties = mappings["properties"]
        self.assertEqual(properties["chainId"], {"type": "keyword"})
        for date_field in ("firstTimestamp", "lastTimestamp", "storedAt"):
            self.assertEqual(properties[date_field], {"type": "date"})
        self.assertEqual(properties["logEvents"]["properties"]["riskScore"], {"type": "float"})
        self.assertEqual(properties["logEvents"]["properties"]["timestamp"], {"type": "date"})
        self.assertTrue(body["template"]["settings"]["index.mapping.ignore_malformed"])
        rule = mappings["dynamic_templates"][0]["strings_are_keywords"]
        self.assertEqual(rule["mapping"], {"type": "keyword", "ignore_above": 1024})
        json.dumps(body)  # it is plain JSON

    async def test_the_template_follows_the_prefix_and_rollover_settings(self):
        with mock.patch.object(settings, "TARGET_INDEX_PREFIX", "chains.v2"):
            self.assertEqual(ElasticSearchClient.template_name(), "chains.v2-template")
            self.assertEqual(ElasticSearchClient.build_target_template()["index_patterns"], ["chains.v2", "chains.v2-*"])

    async def test_installing_the_template_sends_one_idempotent_request(self):
        result = await self.client.ensure_target_template()
        (call,) = self.fake.indices.put_calls
        self.assertEqual(call["name"], "attack-chains-template")
        self.assertEqual(call["index_patterns"], ["attack-chains", "attack-chains-*"])
        self.assertEqual((call["priority"], call["version"]), (client_module.TEMPLATE_PRIORITY, client_module.TEMPLATE_VERSION))
        self.assertIn("mappings", call["template"])
        self.assertEqual(result, {"name": "attack-chains-template", "index_patterns": ["attack-chains", "attack-chains-*"], "version": 1, "acknowledged": True})
        await self.client.ensure_target_template()  # again: same request, nothing to undo
        self.assertEqual(len(self.fake.indices.put_calls), 2)
        self.assertEqual(self.fake.indices.put_calls[0], self.fake.indices.put_calls[1])

    async def test_a_refused_template_is_reported_as_a_storage_error(self):
        self.fake.indices.put_error = api_error(403)
        with self.assertRaises(ChainStorageError) as ctx:
            await self.client.ensure_target_template()
        self.assertIn("attack-chains-template", str(ctx.exception))
        self.assertFalse(ctx.exception.transient)
        self.fake.indices.put_error = TransportError("down")
        with self.assertRaises(ChainStorageError) as ctx:
            await self.client.ensure_target_template()
        self.assertTrue(ctx.exception.transient)

    async def test_template_presence(self):
        self.assertFalse(await self.client.template_exists())
        await self.client.ensure_target_template()
        self.assertTrue(await self.client.template_exists())

    async def test_health_of_a_reachable_cluster(self):
        self.assertEqual(await self.client.health(), {"ok": True, "cluster_name": "lab", "version": "8.17.1"})

    async def test_health_never_raises(self):
        self.fake.info_error = TransportError("connection refused")
        health = await self.client.health()
        self.assertFalse(health["ok"])
        self.assertIn("connection refused", health["error"])
        self.fake.info_error = None
        self.fake.info_result = "not a mapping"
        self.assertEqual(await self.client.health(), {"ok": True, "cluster_name": None, "version": None})

    async def test_counting_alerts_asks_the_same_question_as_the_download(self):
        self.assertEqual(await self.client.count_alerts("now-2d", "now-1d", 30), 42)
        (call,) = self.fake.count_calls
        self.assertEqual(call["index"], settings.ELASTIC_INDEX_PATTERN)
        self.assertEqual(call["query"], ElasticSearchClient.build_alert_query("now-2d", "now-1d", 30))

    async def test_counting_uses_the_configured_window_by_default_and_keeps_a_zero_risk(self):
        await self.client.count_alerts(min_risk_score=0)
        query = self.fake.count_calls[0]["query"]
        self.assertEqual(query, ElasticSearchClient.build_alert_query(settings.TIME_RANGE_GTE, settings.TIME_RANGE_LTE, 0))
        self.assertIn('"kibana.alert.risk_score": {"gte": 0}', json.dumps(query))


class IndexSelection(ElasticClientTestCase):
    def chain(self, **fields):
        return {"chainId": "chain-1", "size": 2, **fields}

    async def test_the_day_is_the_day_the_chain_started_not_the_day_it_was_processed(self):
        chain = self.chain(firstTimestamp="2026-10-01T10:00:00+00:00")
        self.assertEqual(ElasticSearchClient.index_for(chain), "attack-chains-20261001")
        self.fake.index_outcomes = [{"_id": "chain-1"}]
        await self.client.store_standardized_chain(chain)
        self.assertEqual(self.fake.index_calls[0]["index"], "attack-chains-20261001")

    async def test_processing_the_same_chain_again_targets_the_same_index_and_id(self):
        chain = self.chain(firstTimestamp="2026-10-01T10:00:00Z")
        self.fake.index_outcomes = [{"_id": "chain-1"}, {"_id": "chain-1"}]
        await self.client.store_standardized_chain(chain)
        await self.client.store_standardized_chain(dict(chain, storedAt="a later day"))
        first, second = self.fake.index_calls
        self.assertEqual((first["index"], first["id"]), (second["index"], second["id"]))

    async def test_the_utc_day_decides_whatever_offset_the_timestamp_has(self):
        late_evening_in_new_york = self.chain(firstTimestamp="2026-10-01T23:30:00-05:00")
        self.assertEqual(ElasticSearchClient.index_for(late_evening_in_new_york), "attack-chains-20261002")

    async def test_without_a_usable_start_time_the_document_goes_to_todays_index(self):
        today = settings.get_target_index()
        for chain in (self.chain(), self.chain(firstTimestamp=None), self.chain(firstTimestamp="not a time"), self.chain(firstTimestamp=7.5)):
            self.assertEqual(ElasticSearchClient.index_for(chain), today)

    async def test_without_rollover_there_is_one_index(self):
        with mock.patch.object(settings, "TARGET_INDEX_ROLLOVER", "none"):
            self.assertEqual(ElasticSearchClient.index_for(self.chain(firstTimestamp="2026-10-01T10:00:00Z")), "attack-chains")


class FailureKinds(ElasticClientTestCase):
    CHAIN = {"chainId": "chain-1", "size": 2}

    async def test_exhausted_retries_are_marked_transient_so_callers_can_stop_early(self):
        self.fake.index_outcomes = [TransportError("down")] * 2
        with self.assertRaises(ChainStorageError) as ctx:
            await self.client.store_standardized_chain(self.CHAIN, max_retries=1, retry_delay=0.0)
        self.assertTrue(ctx.exception.transient)

    async def test_a_rejected_document_is_not(self):
        self.fake.index_outcomes = [api_error(400)]
        with self.assertRaises(ChainStorageError) as ctx:
            await self.client.store_standardized_chain(self.CHAIN, retry_delay=0.0)
        self.assertFalse(ctx.exception.transient)

    def test_the_error_is_still_constructible_the_old_way(self):
        error = ChainStorageError("x", 1, 2, [{"a": 1}])
        self.assertEqual((error.successful, error.failed, error.errors, error.transient), (1, 2, [{"a": 1}], False))


class SyncClient(unittest.TestCase):
    def test_close_closes_the_underlying_client_once(self):
        class Counter:
            closes = 0

            def close(self):
                Counter.closes += 1

        client = ElasticSyncClient()
        real = client.syncclient
        client.syncclient = Counter()
        client.close()
        client.close()  # idempotent
        self.assertEqual(Counter.closes, 1)
        real.close()


if __name__ == "__main__":
    unittest.main()
