"""Tests for ``transformers/elastic_to_sepses.py``: what an alert becomes in the SEPSes model."""
import copy
import json
import os
import unittest
from datetime import datetime, timedelta
from unittest import mock

for _name, _value in (
    ("ELASTIC_HOST", "https://es.test:9200"),
    ("ELASTIC_USER", "test"),
    ("ELASTIC_PASSWORD", "test"),
    ("NEO4J_PASSWORD", "test"),
):
    os.environ.setdefault(_name, _value)

from cyber_attack_chain.config import settings as settings_module  # noqa: E402
from cyber_attack_chain.config.constants import DEFAULT_SEPSES_BASE_URI  # noqa: E402
from cyber_attack_chain.correlation.chain_correlator import AttackChainCorrelator, CorrelationConfig  # noqa: E402
from cyber_attack_chain.models.threat import MITRESubTechnique, MITRETTP, merge_ttps  # noqa: E402
from cyber_attack_chain.tests.factories import T0, iso, make_alert, minutes  # noqa: E402
from cyber_attack_chain.transformers.elastic_to_sepses import ElasticToSEPSesTransformer  # noqa: E402

BASE = "https://w3id.org/sepses/vocab/event/log#"


def alert(doc_id="a1", ts=T0, source=None, **kwargs):
    """A factory alert with extra ``_source`` content merged in (top-level keys are replaced)."""
    hit = make_alert(doc_id, ts, **kwargs)
    hit["_source"].update(copy.deepcopy(source or {}))
    return hit


def threat(tactic_id, tactic_name, *techniques, framework="MITRE ATT&CK"):
    """One ``kibana.alert.rule.threat`` entry; a technique is ``(id, name, [(sub_id, sub_name), ...])``."""
    return {
        "framework": framework,
        "tactic": {"id": tactic_id, "name": tactic_name},
        "technique": [
            {
                "id": tid,
                "name": tname,
                "subtechnique": [{"id": sid, "name": sname} for sid, sname in (subs[0] if subs else [])],
            }
            for tid, tname, *subs in techniques
        ],
    }


class TransformerCase(unittest.TestCase):
    def setUp(self):
        self.t = ElasticToSEPSesTransformer(BASE)

    def event(self, hit, host_key=None):
        return self.t.transform_log_event(hit, host_key=host_key)


class Construction(unittest.TestCase):
    def test_a_base_without_a_separator_is_repaired(self):
        t = ElasticToSEPSesTransformer("https://example.org/vocab")
        self.assertEqual(t.uri("LogEvent", "x"), "https://example.org/vocab#LogEvent/x")

    def test_a_bad_base_is_rejected(self):
        with self.assertRaises(ValueError):
            ElasticToSEPSesTransformer("not-a-uri")

    def test_the_base_defaults_to_the_settings_value(self):
        with mock.patch.object(settings_module.settings, "SEPSES_BASE_URI", "https://configured.test/vocab#"):
            self.assertEqual(ElasticToSEPSesTransformer().base_uri, "https://configured.test/vocab#")
        self.assertEqual(ElasticToSEPSesTransformer().base_uri, DEFAULT_SEPSES_BASE_URI)

    def test_no_connection_is_opened(self):
        t = ElasticToSEPSesTransformer(BASE)
        self.assertFalse(hasattr(t, "es_client"))
        self.assertFalse(hasattr(t, "es_syncclient"))


class LogEventFields(TransformerCase):
    def test_core_fields(self):
        hit = alert(
            "a1",
            source={
                "kibana.alert.severity": "HIGH",
                "kibana.alert.risk_score": 73.0,
                "kibana.alert.workflow_status": "open",
                "kibana.alert.uuid": "uuid-1",
                "kibana.alert.rule.rule_id": "rule-id-1",
            },
        )
        event = self.event(hit)
        self.assertEqual(event.id, BASE + "LogEvent/a1")
        self.assertEqual(event.timestamp, T0)
        self.assertEqual(event.severity, "high")
        self.assertEqual(event.risk_score, 73)
        self.assertIsInstance(event.risk_score, int)
        self.assertEqual(event.rule_name, "rule-a1")
        self.assertEqual(event.rule_id, "rule-id-1")
        self.assertEqual(event.workflow_status, "open")
        self.assertEqual(event.elastic_uuid, "uuid-1")
        self.assertEqual(event.ancestors, ["evt-1"])

    def test_event_time_is_the_activity_time_and_alert_time_is_kept(self):
        raised = T0 + timedelta(hours=2)
        event = self.event(alert("a1", ts=raised, original_time=T0))
        self.assertEqual(event.timestamp, T0)
        self.assertEqual(event.alert_timestamp, raised)

    def test_without_original_time_the_alert_time_is_used(self):
        event = self.event(alert("a1"))
        self.assertEqual(event.timestamp, event.alert_timestamp)

    def test_fractional_risk_scores_stay_fractional(self):
        self.assertEqual(self.event(alert(source={"kibana.alert.risk_score": 47.5})).risk_score, 47.5)

    def test_numbers_wider_than_64_bits_never_reach_the_graph(self):
        # Neo4j integers are 64-bit: a risk score that wide stays a (finite) float, a process id that wide is dropped
        score = self.event(alert(source={"kibana.alert.risk_score": 1e30})).risk_score
        self.assertEqual(score, 1e30)
        self.assertIsInstance(score, float)
        process = self.event(alert("a", source={"process": {"pid": 1e30, "name": "x", "parent": {"pid": 2**70, "name": "y"}}})).process
        self.assertIsNone(process.pid)
        self.assertIsNone(process.parent_pid)

    def test_a_zero_risk_score_is_kept_and_a_bad_one_is_dropped(self):
        self.assertEqual(self.event(alert(source={"kibana.alert.risk_score": 0})).risk_score, 0)
        self.assertIsNone(self.event(alert(source={"kibana.alert.risk_score": "high"})).risk_score)
        self.assertIsNone(self.event(alert(source={"kibana.alert.risk_score": float("nan")})).risk_score)

    def test_the_uuid_falls_back_to_the_document_id(self):
        self.assertEqual(self.event(alert("a-77")).elastic_uuid, "a-77")

    def test_flat_dotted_keys_and_nested_objects_are_both_read(self):
        nested = alert(
            "n1",
            source={"process": {"entity_id": "P1", "pid": 4, "name": "cmd.exe"}, "user": {"name": "alice"}},
        )
        flat_source = {
            "@timestamp": iso(T0),
            "host.id": "id-h1",
            "host.name": "h1",
            "process.entity_id": "P1",
            "process.pid": 4,
            "process.name": "cmd.exe",
            "user.name": "alice",
        }
        flat = {"_id": "f1", "_source": flat_source}
        a, b = self.event(nested), self.event(flat)
        self.assertEqual((a.process.entity_id, a.process.pid, a.process.name), (b.process.entity_id, b.process.pid, b.process.name))
        self.assertEqual((a.user.username, b.user.username), ("alice", "alice"))
        self.assertEqual(a.host.id, b.host.id)

    def test_an_alert_that_cannot_be_placed_or_identified_is_rejected(self):
        for bad in (
            {"_source": {"@timestamp": iso(T0)}},  # no _id
            {"_id": "", "_source": {"@timestamp": iso(T0)}},
            {"_id": "x", "_source": {"host": {"name": "h"}}},  # no timestamp
            {"_id": "x", "_source": {"@timestamp": "yesterday"}},
            {"_id": "x"},
            "not a mapping",
            None,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.event(bad)

    def test_a_missing_timestamp_is_never_replaced_by_now(self):
        with self.assertRaises(ValueError):
            self.event({"_id": "x", "_source": {}})


class HostIdentity(TransformerCase):
    def test_host_from_the_alert(self):
        host = self.event(alert("a1", host="h1", host_ips=["10.0.0.1", "fe80::1", "10.0.0.1"])).host
        self.assertEqual(host.id, BASE + "Host/id:id-h1")
        self.assertEqual((host.hostname, host.host_id), ("h1", "id-h1"))
        self.assertEqual(host.ips, ["10.0.0.1", "fe80::1"])  # order kept, duplicates dropped
        self.assertEqual(host.ip, "10.0.0.1")

    def test_ipv4_mapped_addresses_collapse_and_garbage_is_dropped(self):
        host = self.event(alert("a1", host_ips=["::ffff:10.0.0.9", "not-an-ip", "10.0.0.9"])).host
        self.assertEqual(host.ips, ["10.0.0.9"])

    def test_the_correlators_host_key_decides_the_node(self):
        name_only = alert("a1", source={"host": {"name": "H1"}})
        plain = self.event(name_only)
        keyed = self.event(name_only, host_key="id:id-h1")
        self.assertEqual(plain.host.id, BASE + "Host/name:h1")
        self.assertEqual(keyed.host.id, BASE + "Host/id:id-h1")
        self.assertEqual(keyed.host.host_id, "id-h1")  # taken from the key
        self.assertEqual(keyed.host.hostname, "H1")

    def test_a_name_only_host_is_keyed_by_its_lower_cased_name(self):
        self.assertEqual(self.event(alert(source={"host": {"name": "WIN-01"}})).host.id, BASE + "Host/name:win-01")
        self.assertEqual(self.event(alert(source={"host": "WIN-01"})).host.id, BASE + "Host/name:win-01")

    def test_an_alert_without_a_host_has_no_host_node(self):
        hit = alert(source={})
        del hit["_source"]["host"]
        event = self.event(hit)
        self.assertIsNone(event.host)
        self.assertIsNone(event.file)  # nothing to scope entities to is not an error


class ProcessIdentity(TransformerCase):
    def test_process_is_scoped_to_its_host_by_entity_id(self):
        process = self.event(alert("a1", entity_id="E1", source={"process": {"entity_id": "E1", "pid": 4242, "name": "powershell.exe",
                                                                          "executable": "C:\\Windows\\powershell.exe",
                                                                          "command_line": "powershell -enc AAA"}})).process
        self.assertEqual(process.id, BASE + "Process/id:id-h1/E1")
        self.assertEqual((process.entity_id, process.pid, process.name), ("E1", 4242, "powershell.exe"))
        self.assertEqual(process.executable, "C:\\Windows\\powershell.exe")
        self.assertEqual(process.command_line, "powershell -enc AAA")

    def test_the_same_entity_id_on_two_hosts_is_two_processes(self):
        a = self.event(alert("a", host="h1", entity_id="E1")).process
        b = self.event(alert("b", host="h2", entity_id="E1")).process
        self.assertNotEqual(a.id, b.id)

    def test_the_same_process_in_two_alerts_is_one_node(self):
        a = self.event(alert("a", entity_id="E1")).process
        b = self.event(alert("b", entity_id="E1")).process
        self.assertEqual(a.id, b.id)

    def test_a_bare_pid_is_never_an_identity(self):
        hit_a = alert("a", source={"process": {"pid": 100, "name": "x"}})
        hit_b = alert("b", source={"process": {"pid": 100, "name": "x"}})
        a, b = self.event(hit_a).process, self.event(hit_b).process
        self.assertEqual(a.id, BASE + "Process/alert/a")
        self.assertNotEqual(a.id, b.id)  # PIDs are reused; two alerts must not be merged on one

    def test_the_parent_is_a_process_of_the_same_host(self):
        process = self.event(alert("a", entity_id="C1", parent_id="P1", source={"process": {"entity_id": "C1", "parent": {
            "entity_id": "P1", "pid": 77, "name": "explorer.exe"}}})).process
        self.assertEqual(process.parent_id, BASE + "Process/id:id-h1/P1")
        self.assertEqual((process.parent_entity_id, process.parent_pid, process.parent_name), ("P1", 77, "explorer.exe"))

    def test_a_process_that_is_its_own_parent_has_no_parent(self):
        process = self.event(alert("a", entity_id="E1", parent_id="E1")).process
        self.assertIsNone(process.parent_id)
        self.assertIsNone(process.parent_entity_id)

    def test_pid_zero_is_a_pid(self):
        process = self.event(alert("a", source={"process": {"pid": 0, "name": "System Idle"}})).process
        self.assertEqual(process.pid, 0)
        self.assertEqual(process.to_dict()["pid"], 0)

    def test_no_process_information_means_no_process(self):
        self.assertIsNone(self.event(alert("a")).process)
        self.assertIsNone(self.event(alert("a", source={"process": {}})).process)


class UserIdentity(TransformerCase):
    def user(self, source, host="h1"):
        return self.event(alert("a", host=host, user=None, source=source)).user

    def test_a_domain_account_is_the_same_user_on_every_host(self):
        a = self.user({"user": {"name": "Alice", "domain": "CORP"}}, host="h1")
        b = self.user({"user": {"name": "alice", "domain": "corp"}}, host="h2")
        self.assertEqual(a.id, BASE + "User/corp/alice")
        self.assertEqual(a.id, b.id)
        self.assertEqual((a.username, a.domain), ("Alice", "CORP"))

    def test_a_local_account_is_scoped_to_its_host(self):
        a = self.user({"user": {"name": "root"}}, host="h1")
        b = self.user({"user": {"name": "root"}}, host="h2")
        self.assertEqual(a.id, BASE + "User/id:id-h1/root")
        self.assertNotEqual(a.id, b.id)

    def test_linux_account_names_are_case_sensitive(self):
        a = self.user({"user": {"name": "Admin"}})
        b = self.user({"user": {"name": "admin"}})
        self.assertNotEqual(a.id, b.id)

    def test_a_windows_local_account_has_the_host_as_its_domain(self):
        a = self.user({"user": {"name": "Administrator", "domain": "H1"}}, host="h1")
        b = self.user({"user": {"name": "Administrator", "domain": "H2"}}, host="h2")
        self.assertEqual(a.id, BASE + "User/id:id-h1/administrator")
        self.assertNotEqual(a.id, b.id)

    def test_a_user_id_alone_is_enough(self):
        user = self.user({"user": {"id": "S-1-5-21-1"}})
        self.assertEqual(user.id, BASE + "User/id:id-h1/id:S-1-5-21-1")
        self.assertEqual(user.user_id, "S-1-5-21-1")
        self.assertIsNone(user.username)

    def test_no_user_means_no_user(self):
        self.assertIsNone(self.user({}))


class FileAndFlow(TransformerCase):
    def test_file_is_scoped_to_the_host_and_hashes_are_normalised(self):
        f = self.event(alert("a", source={"file": {"path": "C:\\Temp\\evil.exe", "name": "evil.exe",
                                                  "hash": {"sha256": "ABCDEF", "md5": "0011", "sha1": "aa"}}})).file
        self.assertEqual(f.id, BASE + "File/id:id-h1/C:%5CTemp%5Cevil.exe")
        self.assertEqual((f.path, f.name), ("C:\\Temp\\evil.exe", "evil.exe"))
        self.assertEqual((f.hash_sha256, f.hash_md5, f.hash_sha1), ("abcdef", "0011", "aa"))

    def test_the_same_path_on_two_hosts_is_two_files(self):
        a = self.event(alert("a", host="h1", source={"file": {"path": "/tmp/x"}})).file
        b = self.event(alert("b", host="h2", source={"file": {"path": "/tmp/x"}})).file
        self.assertNotEqual(a.id, b.id)

    def test_a_file_can_be_identified_by_name_or_by_hash_alone(self):
        by_name = self.event(alert("a", source={"file": {"name": "x.dll"}})).file
        by_hash = self.event(alert("b", source={"file": {"hash": {"sha256": "FF00"}}})).file
        self.assertEqual(by_name.id, BASE + "File/id:id-h1/x.dll")
        self.assertEqual(by_hash.id, BASE + "File/id:id-h1/sha256:ff00")

    def test_no_file_information_means_no_file(self):
        self.assertIsNone(self.event(alert("a")).file)
        self.assertIsNone(self.event(alert("a", source={"file": {"size": 10}})).file)

    def test_network_flow(self):
        flow = self.event(alert("a1", src_ip="10.0.0.1", dst_ip="10.0.0.2", source={
            "source": {"ip": "10.0.0.1", "port": 49152},
            "destination": {"ip": "10.0.0.2", "port": "445"},
            "network": {"transport": "TCP", "protocol": "SMB"},
        })).network_flow
        self.assertEqual(flow.id, BASE + "NetworkFlow/a1")
        self.assertEqual((flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port), ("10.0.0.1", 49152, "10.0.0.2", 445))
        self.assertEqual((flow.transport, flow.protocol), ("tcp", "smb"))

    def test_flow_with_one_end_only_and_list_valued_ips(self):
        flow = self.event(alert("a1", source={"destination": {"ip": ["203.0.113.5", "203.0.113.6"], "port": 443}})).network_flow
        self.assertEqual((flow.src_ip, flow.dst_ip, flow.dst_port), (None, "203.0.113.5", 443))

    def test_invalid_ports_and_addresses_are_dropped(self):
        flow = self.event(alert("a1", source={"source": {"ip": "10.0.0.1", "port": 70000},
                                              "destination": {"ip": "not-an-ip", "port": -1}})).network_flow
        self.assertEqual((flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port), ("10.0.0.1", None, None, None))

    def test_no_addresses_means_no_flow(self):
        self.assertIsNone(self.event(alert("a")).network_flow)
        self.assertIsNone(self.event(alert("a", source={"destination": {"port": 80}})).network_flow)


class Ttps(TransformerCase):
    def ttps(self, *entries):
        return self.t._extract_ttps(list(entries))

    def test_a_technique_belongs_to_the_tactic_of_its_entry(self):
        ttps = self.ttps(
            threat("TA0002", "Execution", ("T1059", "Command and Scripting Interpreter")),
            threat("TA0003", "Persistence", ("T1547", "Boot or Logon Autostart Execution")),
        )
        self.assertEqual(
            [(t.technique_id, t.tactic_id, t.tactic_name) for t in ttps],
            [("T1059", "TA0002", "Execution"), ("T1547", "TA0003", "Persistence")],
        )

    def test_all_subtechniques_are_kept(self):
        (ttp,) = self.ttps(threat("TA0002", "Execution", ("T1059", "CSI", [("T1059.001", "PowerShell"), ("T1059.003", "Windows Command Shell")])))
        self.assertEqual(ttp.subtechniques, [MITRESubTechnique("T1059.001", "PowerShell"), MITRESubTechnique("T1059.003", "Windows Command Shell")])
        self.assertEqual(ttp.subtechnique, "PowerShell")  # the first one, as earlier versions stored

    def test_one_technique_under_two_tactics_gives_two_pairs(self):
        entry = threat("TA0003", "Persistence", ("T1078", "Valid Accounts"))
        other = threat("TA0004", "Privilege Escalation", ("T1078", "Valid Accounts"))
        ttps = self.ttps(entry, other)
        self.assertEqual([(t.technique_id, t.tactic_id) for t in ttps], [("T1078", "TA0003"), ("T1078", "TA0004")])

    def test_a_list_of_tactics_in_one_entry_gives_a_pair_per_tactic(self):
        entry = {"framework": "MITRE ATT&CK",
                 "tactic": [{"id": "TA0003", "name": "Persistence"}, {"id": "TA0004", "name": "Privilege Escalation"}],
                 "technique": [{"id": "T1078", "name": "Valid Accounts"}]}
        self.assertEqual([t.tactic_id for t in self.ttps(entry)], ["TA0003", "TA0004"])

    def test_other_frameworks_are_skipped_and_a_missing_framework_is_accepted(self):
        self.assertEqual(self.ttps(threat("X1", "x", ("Y1", "y"), framework="Some Other Framework")), [])
        entry = threat("TA0002", "Execution", ("T1059", "CSI"))
        del entry["framework"]
        self.assertEqual(len(self.ttps(entry)), 1)

    def test_an_entry_without_a_tactic_still_yields_its_techniques(self):
        (ttp,) = self.ttps({"framework": "MITRE ATT&CK", "technique": [{"id": "T1059", "name": "CSI"}]})
        self.assertEqual((ttp.technique_id, ttp.tactic_id, ttp.tactic_name), ("T1059", None, None))

    def test_a_technique_without_a_name_uses_its_id_and_one_without_an_id_is_dropped(self):
        ttps = self.ttps({"framework": "MITRE ATT&CK", "tactic": {"id": "TA0002"}, "technique": [{"id": "T1059"}, {"name": "no id"}, "junk", None]})
        self.assertEqual([(t.technique_id, t.technique_name) for t in ttps], [("T1059", "T1059")])

    def test_garbage_input_yields_nothing(self):
        for junk in (None, [], {}, "text", 5, [None, "x", 3]):
            with self.subTest(junk=junk):
                self.assertEqual(self.t._extract_ttps(junk), [])

    def test_a_single_object_instead_of_a_list_is_accepted(self):
        self.assertEqual(len(self.t._extract_ttps(threat("TA0002", "Execution", ("T1059", "CSI")))), 1)

    def test_a_bare_tactic_string_is_taken_as_id_or_name(self):
        by_id = {"framework": "MITRE ATT&CK", "tactic": "TA0002", "technique": [{"id": "T1059", "name": "CSI"}]}
        by_name = {"framework": "MITRE ATT&CK", "tactic": "Execution", "technique": [{"id": "T1059", "name": "CSI"}]}
        self.assertEqual([(t.tactic_id, t.tactic_name) for t in self.ttps(by_id)], [("TA0002", None)])
        self.assertEqual([(t.tactic_id, t.tactic_name) for t in self.ttps(by_name)], [(None, "Execution")])

    def test_ttps_are_read_from_the_alert(self):
        event = self.event(alert(source={"kibana.alert.rule.threat": [threat("TA0002", "Execution", ("T1059", "CSI"))]}))
        self.assertEqual([t.technique_id for t in event.ttps], ["T1059"])

    def test_merge_keeps_first_appearance_and_unions_subtechniques(self):
        a = MITRETTP("T1059", "CSI", "TA0002", "Execution", [MITRESubTechnique("T1059.001", "PowerShell")])
        b = MITRETTP("T1059", "CSI", "TA0002", "Execution", [MITRESubTechnique("T1059.001", "PowerShell"), MITRESubTechnique("T1059.003", "cmd")])
        c = MITRETTP("T1059", "CSI", "TA0011", "C2")
        merged = merge_ttps([a, b, c])
        self.assertEqual([(m.technique_id, m.tactic_id) for m in merged], [("T1059", "TA0002"), ("T1059", "TA0011")])
        self.assertEqual([s.id for s in merged[0].subtechniques], ["T1059.001", "T1059.003"])
        self.assertEqual([s.id for s in a.subtechniques], ["T1059.001"])  # inputs are not modified


class Chains(TransformerCase):
    def bucket(self, hits, **config):
        config.setdefault("min_chain_size", 1)
        chains, _ = AttackChainCorrelator(CorrelationConfig(**config)).correlate(hits)
        return chains[0].to_bucket()

    def test_events_are_in_chronological_order_whatever_the_bucket_order(self):
        hits = [alert("late", T0 + minutes(5)), alert("early", T0), alert("mid", T0 + minutes(2))]
        bucket = self.bucket(hits)
        bucket["alerts_in_chain"]["hits"]["hits"].reverse()
        chain = self.t.transform_attack_chain(bucket)
        self.assertEqual([e.id.rsplit("/", 1)[-1] for e in chain.log_events], ["early", "mid", "late"])
        self.assertEqual((chain.first_timestamp, chain.last_timestamp), (T0, T0 + minutes(5)))
        self.assertEqual(chain.size, 3)

    def test_chain_id_and_sizes(self):
        hits = [alert(f"a{i}", T0 + minutes(i), tactic=f"TA{i}", risk=10 + i) for i in range(6)]
        chains, _ = AttackChainCorrelator(CorrelationConfig(min_chain_size=1)).correlate(hits, max_chain_size=3)
        bucket = chains[0].to_bucket()
        chain = self.t.transform_attack_chain(bucket)
        self.assertEqual(chain.chain_id, f"chain-{bucket['key']}")
        self.assertEqual((chain.size, chain.total_size), (3, 6))
        self.assertTrue(chain.truncated)

    def test_links_become_links_between_log_event_uris(self):
        hits = [alert("p", T0, entity_id="E1"), alert("c", T0 + minutes(1), entity_id="E2", parent_id="E1")]
        chain = self.t.transform_attack_chain(self.bucket(hits))
        pairs = [(link.source, link.target, link.reason, link.strength) for link in chain.links]
        self.assertEqual(
            pairs,
            [
                (BASE + "LogEvent/p", BASE + "LogEvent/c", "host_session", "weak"),
                (BASE + "LogEvent/p", BASE + "LogEvent/c", "lineage", "strong"),
            ],
        )

    def test_links_with_unknown_alerts_or_reasons_are_dropped(self):
        bucket = self.bucket([alert("p", T0), alert("c", T0 + minutes(1))])
        bucket["correlation"]["links"] += [
            {"source": "p", "target": "ghost", "reason": "lineage"},
            {"source": "p", "target": "c", "reason": "telepathy"},
            {"source": "p", "target": "p", "reason": "lineage"},
            {"source": "c"},
            "junk",
            {"source": "p", "target": "c", "reason": "host_session"},  # a repeat
        ]
        chain = self.t.transform_attack_chain(bucket)
        self.assertEqual([link.reason for link in chain.links], ["host_session"])

    def test_the_correlators_host_keys_unify_name_only_alerts(self):
        early = alert("early", T0, source={"host": {"name": "H1"}})
        later = alert("later", T0 + minutes(1))
        chain = self.t.transform_attack_chain(self.bucket([early, later]))
        self.assertEqual({e.host.id for e in chain.log_events}, {BASE + "Host/id:id-h1"})

    def test_ttps_are_merged_across_events(self):
        a = alert("a", T0, source={"kibana.alert.rule.threat": [threat("TA0002", "Execution", ("T1059", "CSI", [("T1059.001", "PowerShell")]))]})
        b = alert("b", T0 + minutes(1), source={"kibana.alert.rule.threat": [
            threat("TA0002", "Execution", ("T1059", "CSI", [("T1059.003", "cmd")])),
            threat("TA0008", "Lateral Movement", ("T1021", "Remote Services"))]})
        chain = self.t.transform_attack_chain(self.bucket([a, b]))
        self.assertEqual([(t.technique_id, t.tactic_id) for t in chain.unique_ttps], [("T1059", "TA0002"), ("T1021", "TA0008")])
        self.assertEqual([s.id for s in chain.unique_ttps[0].subtechniques], ["T1059.001", "T1059.003"])

    def test_the_correlation_summary_is_kept_without_the_heavy_parts(self):
        chain = self.t.transform_attack_chain(self.bucket([alert("a", T0), alert("b", T0 + minutes(1))]))
        self.assertEqual(chain.correlation["method"], "entity_time")
        self.assertEqual(chain.correlation["evidence"], {"host_session": 1})
        self.assertTrue(chain.correlation["weak_only"])
        self.assertNotIn("links", chain.correlation)
        self.assertNotIn("host_keys", chain.correlation)

    def test_the_summary_does_not_alias_the_bucket(self):
        bucket = self.bucket([alert("a", T0), alert("b", T0 + minutes(1))])
        chain = self.t.transform_attack_chain(bucket)
        chain.correlation["evidence"]["host_session"] = 99
        self.assertEqual(bucket["correlation"]["evidence"], {"host_session": 1})

    def test_an_alert_that_cannot_be_transformed_is_skipped_and_counted(self):
        bucket = self.bucket([alert("a", T0), alert("b", T0 + minutes(1))])
        bucket["alerts_in_chain"]["hits"]["hits"].append({"_id": "broken", "_source": {}})
        chain = self.t.transform_attack_chain(bucket)
        self.assertEqual(chain.size, 2)
        self.assertEqual(chain.correlation["skipped_events"], 1)

    def test_a_bucket_without_a_key_gets_a_stable_one_from_its_first_event(self):
        bucket = self.bucket([alert("a", T0), alert("b", T0 + minutes(1))])
        del bucket["key"]
        first = self.t.transform_attack_chain(bucket).chain_id
        self.assertRegex(first, r"^chain-[0-9a-f]{16}$")
        self.assertEqual(first, self.t.transform_attack_chain(bucket).chain_id)

    def test_nothing_to_derive_a_key_from_is_an_error(self):
        with self.assertRaises(ValueError):
            self.t.transform_attack_chain({"alerts_in_chain": {"hits": {"hits": []}}})

    def test_an_empty_bucket_gives_an_empty_chain(self):
        chain = self.t.transform_attack_chain({"key": "k", "alerts_in_chain": {"hits": {"hits": []}}})
        self.assertEqual((chain.chain_id, chain.size, chain.first_timestamp, chain.last_timestamp), ("chain-k", 0, None, None))

    def test_a_bucket_from_the_old_aggregation_still_works(self):
        hits = [alert("a", T0), alert("b", T0 + minutes(1))]
        old = {"key": "ancestor-1", "doc_count": 2, "alerts_in_chain": {"hits": {"hits": hits}}}
        chain = self.t.transform_attack_chain(old)
        self.assertEqual((chain.chain_id, chain.size, chain.links, chain.correlation), ("chain-ancestor-1", 2, [], {}))


class StandardizedDocument(TransformerCase):
    def test_the_document_is_json_serialisable_and_complete(self):
        hits = [
            alert("a", T0, entity_id="E1", src_ip="10.0.0.1", dst_ip="10.0.0.2",
                  source={"kibana.alert.severity": "high", "kibana.alert.rule.threat": [threat("TA0002", "Execution", ("T1059", "CSI", [("T1059.001", "PowerShell")]))]}),
            alert("b", T0 + minutes(1), entity_id="E2", parent_id="E1"),
        ]
        chains, _ = AttackChainCorrelator(CorrelationConfig(min_chain_size=1)).correlate(hits)
        chain = self.t.transform_attack_chain(chains[0].to_bucket())
        document = chain.to_dict()
        json.dumps(document)  # raises when anything in it is not plain JSON
        self.assertEqual(
            set(document),
            {"chainId", "size", "totalSize", "truncated", "firstTimestamp", "lastTimestamp", "logEvents", "uniqueTtps", "links", "correlation", "storedAt"},
        )
        self.assertEqual(document["chainId"], chain.chain_id)
        self.assertEqual((document["size"], document["totalSize"], document["truncated"]), (2, 2, False))
        self.assertEqual(document["firstTimestamp"], T0.isoformat())
        first = document["logEvents"][0]
        self.assertEqual(first["id"], BASE + "LogEvent/a")
        self.assertEqual(first["severity"], "high")
        self.assertEqual(first["host"]["hostId"], "id-h1")
        self.assertEqual(first["process"]["entityId"], "E1")
        self.assertEqual(first["networkFlow"]["dstIp"], "10.0.0.2")
        self.assertEqual(first["ttps"][0]["subtechniques"], [{"id": "T1059.001", "name": "PowerShell"}])
        self.assertEqual(document["uniqueTtps"][0]["techniqueId"], "T1059")
        self.assertIn({"source": BASE + "LogEvent/a", "target": BASE + "LogEvent/b", "reason": "lineage", "strength": "strong"}, document["links"])
        datetime.fromisoformat(document["storedAt"])

    def test_empty_values_are_left_out_but_zero_is_kept(self):
        event = self.event(alert("a", tactic=None, source={"kibana.alert.risk_score": 0}))  # no threat entry
        d = event.to_dict()
        self.assertEqual(d["riskScore"], 0)
        self.assertNotIn("severity", d)
        self.assertNotIn("file", d)
        self.assertNotIn("ttps", d)
        self.assertEqual(d["ancestors"], ["evt-1"])

    def test_a_log_event_without_a_timestamp_cannot_be_built(self):
        from cyber_attack_chain.models.event import SEPSesLogEvent

        with self.assertRaises(ValueError):
            SEPSesLogEvent(id="x")


if __name__ == "__main__":
    unittest.main()
