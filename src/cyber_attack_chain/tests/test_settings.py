"""Tests for ``config/settings.py``: validation, derived values and the lazy ``settings`` object."""
import os
import re
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from pydantic import ValidationError

from cyber_attack_chain.config import settings as settings_module
from cyber_attack_chain.config.settings import (
    ConfigurationError,
    Settings,
    get_settings,
    is_valid_es_time,
    reset_settings,
)
from cyber_attack_chain.correlation.chain_correlator import CorrelationConfig
from cyber_attack_chain.utils.credentials import reveal

BASE_ENV = {
    "ELASTIC_HOST": "https://es.test:9200",
    "ELASTIC_USER": "elastic-user",
    "ELASTIC_PASSWORD": "pw-elastic-secret",
    "NEO4J_PASSWORD": "pw-neo4j-secret",
}
SECRETS = ("pw-elastic-secret", "pw-neo4j-secret")


def build(**overrides):
    """
    ``Settings`` built from BASE_ENV plus ``overrides`` and nothing else: the ambient
    environment is cleared and no ``.env`` file is read.  An override of ``None`` removes
    that variable.
    """
    env = {**BASE_ENV, **overrides}
    env = {key: value for key, value in env.items() if value is not None}
    with mock.patch.dict(os.environ, env, clear=True):
        return Settings(_env_file=None)


def errors_of(**overrides):
    """The text of the validation error ``build`` raises (fails the test if it does not raise)."""
    try:
        build(**overrides)
    except ValidationError as exc:
        return str(exc)
    raise AssertionError(f"expected a ValidationError for {overrides}")


@contextmanager
def isolated_environment(**env):
    """A clean environment in an empty working directory, with the settings cache reset."""
    previous = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        try:
            with mock.patch.dict(os.environ, env, clear=True):
                reset_settings()
                try:
                    yield Path(tmp)
                finally:
                    reset_settings()
        finally:
            os.chdir(previous)


class Defaults(unittest.TestCase):
    def test_documented_defaults(self):
        s = build()
        self.assertEqual(s.ELASTIC_PATH_PREFIX, "/elastic")
        self.assertTrue(s.ELASTIC_VERIFY_CERTS)
        self.assertEqual(s.ELASTIC_INDEX_PATTERN, ".internal.alerts-security.alerts-default-*")
        self.assertEqual(s.TARGET_INDEX_ROLLOVER, "daily")
        self.assertEqual(s.NEO4J_URI, "bolt://localhost:7687")
        self.assertEqual((s.TIME_RANGE_GTE, s.TIME_RANGE_LTE), ("now-24h", "now"))
        self.assertEqual((s.MIN_RISK_SCORE, s.MAX_CHAINS, s.MAX_CHAIN_SIZE), (0, 100, 100))
        self.assertEqual(s.LOG_LEVEL, "INFO")
        self.assertIsNone(s.NEO4J_DATABASE)
        self.assertIsNone(s.LOG_FILE)

    def test_correlation_defaults_match_the_correlator(self):
        self.assertEqual(CorrelationConfig.from_settings(build()), CorrelationConfig())

    def test_every_correlation_option_reaches_the_correlator(self):
        s = build(
            CHAIN_HOST_GAP_MINUTES="10",
            CHAIN_LINEAGE_WINDOW_HOURS="2.5",
            CHAIN_LATERAL_WINDOW_MINUTES="7",
            CHAIN_MAX_SPAN_HOURS="12",
            CHAIN_MIN_SIZE="3",
            CHAIN_MIN_TACTICS="2",
            CHAIN_MAX_LATERAL_FAN="9",
            CHAIN_ENABLE_HOST_SESSIONS="false",
            CHAIN_ENABLE_LATERAL="no",
        )
        self.assertEqual(
            CorrelationConfig.from_settings(s),
            CorrelationConfig(
                host_gap=timedelta(minutes=10),
                lineage_window=timedelta(hours=2.5),
                lateral_window=timedelta(minutes=7),
                max_span=timedelta(hours=12),
                min_chain_size=3,
                min_distinct_tactics=2,
                max_lateral_fan=9,
                enable_host_sessions=False,
                enable_lateral_movement=False,
            ),
        )

    def test_variable_names_are_case_insensitive(self):
        with mock.patch.dict(os.environ, {**BASE_ENV, "max_chains": "7"}, clear=True):
            self.assertEqual(Settings(_env_file=None).MAX_CHAINS, 7)

    def test_unrelated_variables_are_ignored(self):
        with mock.patch.dict(os.environ, {**BASE_ENV, "PATH": "/bin", "SOMETHING_ELSE": "1"}, clear=True):
            Settings(_env_file=None)


class RequiredValues(unittest.TestCase):
    def test_missing_host_and_password_are_both_reported(self):
        text = errors_of(ELASTIC_HOST=None, NEO4J_PASSWORD=None)
        self.assertIn("ELASTIC_HOST", text)
        self.assertIn("NEO4J_PASSWORD", text)

    def test_empty_values_count_as_missing(self):
        self.assertIn("NEO4J_PASSWORD", errors_of(NEO4J_PASSWORD=""))
        self.assertIn("ELASTIC_HOST", errors_of(ELASTIC_HOST=""))

    def test_credentials_rule(self):
        # an API key alone is enough ...
        build(ELASTIC_USER=None, ELASTIC_PASSWORD=None, ELASTIC_API_KEY="key-1")
        # ... as is a user with a password ...
        build()
        # ... but a user without a password, a password without a user, or neither is not
        for overrides in (
            {"ELASTIC_PASSWORD": None},
            {"ELASTIC_USER": None},
            {"ELASTIC_USER": None, "ELASTIC_PASSWORD": None},
            {"ELASTIC_USER": "   "},
        ):
            with self.subTest(overrides=overrides):
                self.assertIn("ELASTIC_API_KEY", errors_of(**overrides))

    def test_blank_optional_values_are_unset(self):
        s = build(ELASTIC_CA_CERTS=" ", NEO4J_DATABASE="  ", LOG_FILE=" ", NEODASH_URL=" ", ELASTIC_API_KEY=" ")
        self.assertIsNone(s.ELASTIC_CA_CERTS)
        self.assertIsNone(s.NEO4J_DATABASE)
        self.assertIsNone(s.LOG_FILE)
        self.assertIsNone(s.NEODASH_URL)
        self.assertIsNone(s.ELASTIC_API_KEY)


class SecretHandling(unittest.TestCase):
    def test_secrets_are_masked_in_every_rendering(self):
        s = build(ELASTIC_API_KEY="api-key-secret")
        for rendering in (repr(s), str(s), repr(s.model_dump()), repr(s.NEO4J_PASSWORD)):
            for secret in (*SECRETS, "api-key-secret"):
                self.assertNotIn(secret, rendering)

    def test_reveal_returns_the_plain_text(self):
        s = build()
        self.assertEqual(reveal(s.ELASTIC_PASSWORD), "pw-elastic-secret")
        self.assertEqual(reveal(s.NEO4J_PASSWORD), "pw-neo4j-secret")
        self.assertIsNone(reveal(s.ELASTIC_API_KEY))

    def test_configuration_error_never_contains_a_secret(self):
        with isolated_environment(**BASE_ENV, NEO4J_URI="http://wrong", TIME_RANGE_GTE="yesterday"):
            with self.assertRaises(ConfigurationError) as caught:
                get_settings()
        for secret in SECRETS:
            self.assertNotIn(secret, str(caught.exception))

    def test_a_host_with_embedded_credentials_is_rejected_without_echoing_them(self):
        for host in ("https://bob:hunter2@es.test:9200", "https://hunter2@es.test:9200", "https://:hunter2@es.test:9200"):
            with self.subTest(host=host):
                text = errors_of(ELASTIC_HOST=host)
                self.assertIn("must not contain credentials", text)
                self.assertNotIn("hunter2", text)


class ElasticsearchSettings(unittest.TestCase):
    def test_host_is_normalised(self):
        self.assertEqual(build(ELASTIC_HOST="https://es.test:9200/").ELASTIC_HOST, "https://es.test:9200")
        self.assertEqual(build(ELASTIC_HOST=" http://10.0.0.5 ").ELASTIC_HOST, "http://10.0.0.5")

    def test_bad_hosts_are_rejected(self):
        for host in ("es.test:9200", "ftp://es.test", "https://", "https://es.test:abc", "just words"):
            with self.subTest(host=host):
                self.assertIn("ELASTIC_HOST", errors_of(ELASTIC_HOST=host))

    def test_elastic_url_applies_the_proxy_prefix(self):
        self.assertEqual(build().elastic_url, "https://es.test:9200/elastic")
        self.assertEqual(build(ELASTIC_PATH_PREFIX="es/api/").elastic_url, "https://es.test:9200/es/api")
        self.assertEqual(build(ELASTIC_PATH_PREFIX="/elastic/").ELASTIC_PATH_PREFIX, "/elastic")

    def test_a_slash_means_no_prefix(self):
        # a blank variable would be ignored and give the default, so "/" is the way to say "none"
        self.assertEqual(build(ELASTIC_PATH_PREFIX="/").elastic_url, "https://es.test:9200")
        self.assertEqual(build(ELASTIC_PATH_PREFIX="").ELASTIC_PATH_PREFIX, "/elastic")

    def test_without_a_prefix_the_path_of_the_host_is_kept(self):
        s = build(ELASTIC_HOST="https://proxy.test/es/", ELASTIC_PATH_PREFIX="/")
        self.assertEqual(s.elastic_url, "https://proxy.test/es")

    def test_a_prefix_replaces_the_path_of_the_host(self):
        s = build(ELASTIC_HOST="https://proxy.test/ignored", ELASTIC_PATH_PREFIX="/elastic")
        self.assertEqual(s.elastic_url, "https://proxy.test/elastic")

    def test_tls_verification_is_on_by_default_and_can_be_switched_off(self):
        self.assertTrue(build().ELASTIC_VERIFY_CERTS)
        for text in ("false", "0", "no", "off"):
            with self.subTest(text=text):
                self.assertFalse(build(ELASTIC_VERIFY_CERTS=text).ELASTIC_VERIFY_CERTS)

    def test_ca_bundle_must_exist(self):
        self.assertIn("CA bundle not found", errors_of(ELASTIC_CA_CERTS="/definitely/not/here.pem"))
        with tempfile.NamedTemporaryFile(suffix=".pem") as bundle:
            self.assertEqual(build(ELASTIC_CA_CERTS=bundle.name).ELASTIC_CA_CERTS, Path(bundle.name))

    def test_a_ca_bundle_needs_an_https_host(self):
        with tempfile.NamedTemporaryFile(suffix=".pem") as bundle:
            self.assertIn("ELASTIC_CA_CERTS", errors_of(ELASTIC_HOST="http://es.test:9200", ELASTIC_CA_CERTS=bundle.name))
            self.assertEqual(build(ELASTIC_HOST="https://es.test:9200", ELASTIC_CA_CERTS=bundle.name).ELASTIC_CA_CERTS, Path(bundle.name))
        self.assertEqual(build(ELASTIC_HOST="http://es.test:9200").ELASTIC_HOST, "http://es.test:9200")  # plain http without one is fine

    def test_point_in_time_keep_alive(self):
        self.assertEqual(build(ELASTIC_PIT_KEEP_ALIVE="90s").ELASTIC_PIT_KEEP_ALIVE, "90s")
        for bad in ("0m", "2 minutes", "m", "-1m", "1.5m"):
            with self.subTest(value=bad):
                self.assertIn("ELASTIC_PIT_KEEP_ALIVE", errors_of(ELASTIC_PIT_KEEP_ALIVE=bad))

    def test_numeric_limits(self):
        for name, bad in (
            ("ELASTIC_PAGE_SIZE", "0"),
            ("ELASTIC_PAGE_SIZE", "10001"),
            ("ELASTIC_REQUEST_TIMEOUT", "0"),
            ("ELASTIC_MAX_RETRIES", "-1"),
            ("CHAIN_MAX_ALERTS_SCANNED", "0"),
        ):
            with self.subTest(name=name, value=bad):
                self.assertIn(name, errors_of(**{name: bad}))
        self.assertEqual(build(ELASTIC_PAGE_SIZE="10000").ELASTIC_PAGE_SIZE, 10_000)
        self.assertEqual(build(ELASTIC_MAX_RETRIES="0").ELASTIC_MAX_RETRIES, 0)


class TargetIndex(unittest.TestCase):
    def test_daily_index_uses_the_utc_date(self):
        s = build(TARGET_INDEX_PREFIX="chains")
        self.assertEqual(s.get_target_index(datetime(2026, 10, 1, 23, 30, tzinfo=timezone.utc)), "chains-20261001")
        # 01:00 on Oct 2 in Tehran (+03:30) is still Oct 1 in UTC
        tehran = timezone(timedelta(hours=3, minutes=30))
        self.assertEqual(s.get_target_index(datetime(2026, 10, 2, 1, 0, tzinfo=tehran)), "chains-20261001")

    def test_a_naive_datetime_is_taken_as_utc(self):
        self.assertEqual(build().get_target_index(datetime(2026, 1, 5, 0, 0)), "attack-chains-20260105")

    def test_default_is_today(self):
        today = datetime.now(timezone.utc)
        self.assertIn(build().get_target_index(), {
            f"attack-chains-{today:%Y%m%d}",
            f"attack-chains-{today + timedelta(seconds=2):%Y%m%d}",  # the clock may tick over a midnight
        })

    def test_without_rollover_there_is_a_single_index(self):
        s = build(TARGET_INDEX_ROLLOVER="none")
        self.assertEqual(s.get_target_index(), "attack-chains")
        self.assertEqual(s.get_target_index(datetime(2026, 1, 1, tzinfo=timezone.utc)), "attack-chains")

    def test_rollover_value_is_case_insensitive_and_checked(self):
        self.assertEqual(build(TARGET_INDEX_ROLLOVER=" DAILY ").TARGET_INDEX_ROLLOVER, "daily")
        self.assertIn("TARGET_INDEX_ROLLOVER", errors_of(TARGET_INDEX_ROLLOVER="weekly"))

    def test_prefix_must_be_a_valid_index_name(self):
        self.assertEqual(build(TARGET_INDEX_PREFIX="chains.v2_a-b").TARGET_INDEX_PREFIX, "chains.v2_a-b")
        for bad in ("Attack-Chains", "_hidden", "-x", "a b", "a/b", "a*", "a,b", "x" * 202):
            with self.subTest(prefix=bad):
                self.assertIn("TARGET_INDEX_PREFIX", errors_of(TARGET_INDEX_PREFIX=bad))

    def test_template_patterns_cover_both_rollover_modes(self):
        self.assertEqual(build(TARGET_INDEX_PREFIX="c").target_index_patterns(), ["c", "c-*"])


class Neo4jSettings(unittest.TestCase):
    def test_every_driver_scheme_is_accepted(self):
        for scheme in ("bolt", "bolt+s", "bolt+ssc", "neo4j", "neo4j+s", "neo4j+ssc"):
            with self.subTest(scheme=scheme):
                uri = f"{scheme}://db.test:7687"
                self.assertEqual(build(NEO4J_URI=uri).NEO4J_URI, uri)

    def test_bad_uris_are_rejected(self):
        for uri in ("http://db.test:7687", "db.test:7687", "bolt://", "bolt:db"):
            with self.subTest(uri=uri):
                self.assertIn("NEO4J_URI", errors_of(NEO4J_URI=uri))

    def test_a_uri_with_embedded_credentials_is_rejected_without_echoing_them(self):
        for uri in ("bolt://neo4j:hunter2@db.test:7687", "neo4j+s://neo4j:hunter2@db.test", "bolt://hunter2@db.test:7687", "bolt://:hunter2@db.test:7687"):
            with self.subTest(uri=uri):
                text = errors_of(NEO4J_URI=uri)
                self.assertIn("NEO4J_URI", text)
                self.assertIn("must not contain credentials", text)
                self.assertNotIn("hunter2", text)

    def test_a_bad_uri_is_never_echoed(self):
        # no scheme, so it is rejected for that - and it still holds a password
        for uri in ("neo4j:hunter2@db.test:7687", "hunter2@db.test", "http://neo4j:hunter2@db.test:7687"):
            with self.subTest(uri=uri):
                text = errors_of(NEO4J_URI=uri)
                self.assertIn("NEO4J_URI", text)
                self.assertNotIn("hunter2", text)

    def test_password_is_required(self):
        self.assertIn("NEO4J_PASSWORD", errors_of(NEO4J_PASSWORD=None))

    def test_database_and_retry_settings(self):
        self.assertEqual(build(NEO4J_DATABASE="graph").NEO4J_DATABASE, "graph")
        self.assertEqual(build(NEO4J_WRITE_RETRIES="0").NEO4J_WRITE_RETRIES, 0)
        self.assertIn("NEO4J_WRITE_RETRIES", errors_of(NEO4J_WRITE_RETRIES="21"))
        self.assertIn("NEO4J_MAX_POOL_SIZE", errors_of(NEO4J_MAX_POOL_SIZE="0"))


class QueryParameters(unittest.TestCase):
    VALID = (
        "now",
        "now-24h",
        "now-7d/d",
        "now/d",
        "now+1h",
        "now-1M/M",
        "2026-01-31",
        "2026-01-31T00:00:00Z",
        "2026-01-31T00:00:00.123Z",
        "2026-01-31T00:00:00+03:30",
        "2026-01-31 08:00:00",
        "2026-01-31||+1M/d",
        "1759999999999",
    )
    INVALID = ("", "yesterday", "now-24", "now-1x", "24h", "now 24h", "now-h", "2026/01/31", "2026-01", "tomorrow||+1d")

    def test_valid_date_expressions(self):
        for text in self.VALID:
            with self.subTest(text=text):
                self.assertTrue(is_valid_es_time(text))
                self.assertEqual(build(TIME_RANGE_GTE=text).TIME_RANGE_GTE, text)

    def test_invalid_date_expressions(self):
        for text in self.INVALID:
            with self.subTest(text=text):
                self.assertFalse(is_valid_es_time(text))
        for text in ("yesterday", "now-24", "2026/01/31"):
            with self.subTest(text=text):
                self.assertIn("TIME_RANGE_LTE", errors_of(TIME_RANGE_LTE=text))

    def test_numeric_limits(self):
        for name, bad in (
            ("MIN_RISK_SCORE", "-1"),
            ("MIN_RISK_SCORE", "101"),
            ("MAX_CHAINS", "0"),
            ("MAX_CHAINS", "501"),
            ("MAX_CHAIN_SIZE", "0"),
            ("MAX_CHAIN_SIZE", "1001"),
        ):
            with self.subTest(name=name, value=bad):
                self.assertIn(name, errors_of(**{name: bad}))
        s = build(MIN_RISK_SCORE="100", MAX_CHAINS="500", MAX_CHAIN_SIZE="1000")
        self.assertEqual((s.MIN_RISK_SCORE, s.MAX_CHAINS, s.MAX_CHAIN_SIZE), (100, 500, 1000))


class CorrelationSettings(unittest.TestCase):
    def test_durations_must_be_positive(self):
        for name in (
            "CHAIN_HOST_GAP_MINUTES",
            "CHAIN_LINEAGE_WINDOW_HOURS",
            "CHAIN_LATERAL_WINDOW_MINUTES",
            "CHAIN_MAX_SPAN_HOURS",
        ):
            for bad in ("0", "-5"):
                with self.subTest(name=name, value=bad):
                    self.assertIn(name, errors_of(**{name: bad}))

    def test_counts(self):
        self.assertIn("CHAIN_MIN_SIZE", errors_of(CHAIN_MIN_SIZE="0"))
        self.assertIn("CHAIN_MAX_LATERAL_FAN", errors_of(CHAIN_MAX_LATERAL_FAN="0"))
        self.assertIn("CHAIN_MIN_TACTICS", errors_of(CHAIN_MIN_TACTICS="-1"))
        self.assertEqual(build(CHAIN_MIN_TACTICS="0").CHAIN_MIN_TACTICS, 0)

    def test_fractional_durations_are_accepted(self):
        self.assertEqual(build(CHAIN_HOST_GAP_MINUTES="0.5").CHAIN_HOST_GAP_MINUTES, 0.5)


class LoggingAndOntologySettings(unittest.TestCase):
    def test_log_levels_are_normalised(self):
        for given, expected in (("debug", "DEBUG"), (" Info ", "INFO"), ("warn", "WARNING"), ("fatal", "CRITICAL")):
            with self.subTest(given=given):
                self.assertEqual(build(LOG_LEVEL=given).LOG_LEVEL, expected)
        self.assertIn("LOG_LEVEL", errors_of(LOG_LEVEL="loud"))

    def test_log_file_is_a_path(self):
        self.assertEqual(build(LOG_FILE="logs/run.log").LOG_FILE, Path("logs/run.log"))

    def test_sepses_namespace_gets_a_separator(self):
        self.assertEqual(build(SEPSES_BASE_URI="https://example.org/vocab").SEPSES_BASE_URI, "https://example.org/vocab#")
        self.assertEqual(build(SEPSES_BASE_URI="https://example.org/vocab/").SEPSES_BASE_URI, "https://example.org/vocab/")
        self.assertIn("SEPSES_BASE_URI", errors_of(SEPSES_BASE_URI="ftp://example.org/vocab"))
        self.assertIn("SEPSES_BASE_URI", errors_of(SEPSES_BASE_URI="not a uri"))

    def test_neodash_url(self):
        self.assertEqual(build(NEODASH_URL=" http://localhost:5005 ").NEODASH_URL, "http://localhost:5005")
        self.assertEqual(build(NEODASH_URL="https://dash.example.com:5005/").NEODASH_URL, "https://dash.example.com:5005/")
        self.assertIn("NEODASH_URL", errors_of(NEODASH_URL="localhost:5005"))
        for bad in ("http://", "ftp://dash.test", "dash.test"):
            with self.subTest(url=bad):
                self.assertIn("NEODASH_URL", errors_of(NEODASH_URL=bad))

    def test_a_neodash_url_with_credentials_is_rejected_without_echoing_them(self):
        # the URL is printed by `show-attack-chain` and `config`, so a password in it would reach the terminal
        for url in ("https://bob:hunter2@dash.test:5005", "http://hunter2@dash.test", "http://:hunter2@dash.test", "bob:hunter2@dash.test"):
            with self.subTest(url=url):
                text = errors_of(NEODASH_URL=url)
                self.assertIn("NEODASH_URL", text)
                self.assertNotIn("hunter2", text)


class DotEnvFile(unittest.TestCase):
    """The ``.env`` file: read when present, below the real environment, tolerant of other keys."""

    def write_env(self, directory: Path, text: str) -> Path:
        path = directory / "test.env"
        path.write_text(text, encoding="utf-8")
        return path

    def load(self, path: Path, **env):
        with mock.patch.dict(os.environ, env, clear=True):
            return Settings(_env_file=path)

    def test_values_come_from_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env(
                Path(tmp),
                "ELASTIC_HOST=https://file.test:9200\nELASTIC_API_KEY=k\nNEO4J_PASSWORD=from-file\nMAX_CHAINS=7\n",
            )
            s = self.load(path)
        self.assertEqual(s.ELASTIC_HOST, "https://file.test:9200")
        self.assertEqual(s.MAX_CHAINS, 7)
        self.assertEqual(reveal(s.NEO4J_PASSWORD), "from-file")

    def test_the_environment_wins_over_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env(Path(tmp), "MAX_CHAINS=9\nELASTIC_HOST=https://file.test:9200\n")
            s = self.load(path, **BASE_ENV, MAX_CHAINS="7")
        self.assertEqual(s.MAX_CHAINS, 7)
        self.assertEqual(s.ELASTIC_HOST, "https://es.test:9200")

    def test_unknown_keys_and_blank_values_in_the_file_are_harmless(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_env(Path(tmp), "SOMETHING_ELSE=1\nLOG_FILE=\nTIME_RANGE_GTE=\nMAX_CHAINS=11\n")
            s = self.load(path, **BASE_ENV)
        self.assertIsNone(s.LOG_FILE)
        self.assertEqual(s.TIME_RANGE_GTE, "now-24h")
        self.assertEqual(s.MAX_CHAINS, 11)


class EnvExample(unittest.TestCase):
    """``.env.example`` must stay in step with ``Settings`` - it is the documentation."""

    PATH = Path(__file__).resolve().parents[3] / ".env.example"
    KEY = re.compile(r"^\s*#?\s*([A-Z][A-Z0-9_]*)=", re.MULTILINE)

    @classmethod
    def setUpClass(cls):
        if not cls.PATH.is_file():
            raise unittest.SkipTest(f"{cls.PATH} not found (the tests are not running from the project layout)")
        cls.keys = set(cls.KEY.findall(cls.PATH.read_text(encoding="utf-8")))

    def test_every_setting_is_documented(self):
        missing = sorted(set(Settings.model_fields) - self.keys)
        self.assertEqual(missing, [], f"missing from .env.example: {missing}")

    def test_the_file_documents_no_unknown_setting(self):
        unknown = sorted(self.keys - set(Settings.model_fields))
        self.assertEqual(unknown, [], f"not a Settings field (typo?): {unknown}")

    def test_the_example_is_a_valid_configuration(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            s = Settings(_env_file=self.PATH)
        self.assertEqual(s.ELASTIC_PATH_PREFIX, "/elastic")
        self.assertTrue(s.ELASTIC_VERIFY_CERTS)

    def test_the_example_repeats_the_defaults(self):
        # a default changed in settings.py but not in the example would mislead whoever copies it
        with mock.patch.dict(os.environ, {}, clear=True):
            from_example = Settings(_env_file=self.PATH)
        defaults = build()
        for name in Settings.model_fields:
            if name in {"ELASTIC_HOST", "ELASTIC_USER", "ELASTIC_PASSWORD", "NEO4J_PASSWORD"}:
                continue  # placeholders by design
            with self.subTest(name=name):
                self.assertEqual(getattr(from_example, name), getattr(defaults, name))


class Hermetic(unittest.TestCase):
    def test_the_tests_do_not_read_the_developers_env_file(self):
        # tests/__init__.py switches the default off; a test that wants a file passes _env_file=
        self.assertIsNone(Settings.model_config.get("env_file"))
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".env").write_text("MAX_CHAINS=7\n", encoding="utf-8")
            previous = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.dict(os.environ, BASE_ENV, clear=True):
                    self.assertEqual(Settings().MAX_CHAINS, 100)
            finally:
                os.chdir(previous)


class LazySettings(unittest.TestCase):
    def test_a_missing_variable_is_reported_when_settings_are_first_used(self):
        with isolated_environment():
            with self.assertRaises(ConfigurationError) as caught:
                settings_module.settings.MAX_CHAINS
        message = str(caught.exception)
        for expected in ("ELASTIC_HOST", "NEO4J_PASSWORD", ".env.example"):
            self.assertIn(expected, message)

    def test_a_failed_load_is_not_cached(self):
        with isolated_environment():
            with self.assertRaises(ConfigurationError):
                get_settings()
            with mock.patch.dict(os.environ, BASE_ENV):
                self.assertEqual(settings_module.settings.ELASTIC_HOST, "https://es.test:9200")

    def test_settings_are_built_once_until_reset(self):
        with isolated_environment(**BASE_ENV):
            first = get_settings()
            self.assertIs(get_settings(), first)
            with mock.patch.dict(os.environ, {"MAX_CHAINS": "7"}):
                self.assertEqual(get_settings().MAX_CHAINS, 100)  # cached
                reset_settings()
                self.assertEqual(get_settings().MAX_CHAINS, 7)

    def test_the_proxy_reads_and_can_be_patched_like_a_settings_object(self):
        with isolated_environment(**BASE_ENV):
            proxy = settings_module.settings
            self.assertEqual(proxy.MAX_CHAINS, 100)
            self.assertEqual(proxy.get_target_index(datetime(2026, 3, 4, tzinfo=timezone.utc)), "attack-chains-20260304")
            with mock.patch.object(proxy, "MAX_CHAINS", 5):
                self.assertEqual(proxy.MAX_CHAINS, 5)
                self.assertEqual(get_settings().MAX_CHAINS, 5)
            self.assertEqual(proxy.MAX_CHAINS, 100)
            self.assertIn("MAX_CHAINS", dir(proxy))

    def test_the_proxy_does_not_leak_secrets_through_repr(self):
        with isolated_environment(**BASE_ENV):
            for secret in SECRETS:
                self.assertNotIn(secret, repr(settings_module.settings))


if __name__ == "__main__":
    unittest.main()
