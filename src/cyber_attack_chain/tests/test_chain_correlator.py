import random
import unittest
from datetime import timedelta
from types import SimpleNamespace

from cyber_attack_chain.correlation.chain_correlator import (
    AttackChainCorrelator,
    CorrelationConfig,
    _parse_ts,
    _usable_for_lateral,
)
from cyber_attack_chain.tests.factories import T0, ids, make_alert, minutes


def run(hits, *, max_chains=100, max_chain_size=100, **config):
    config.setdefault("min_chain_size", 1)
    return AttackChainCorrelator(CorrelationConfig(**config)).correlate(
        hits, max_chains=max_chains, max_chain_size=max_chain_size
    )


def chain_sets(chains):
    return sorted(sorted(ids(c)) for c in chains)


class AncestorGroupingRegression(unittest.TestCase):
    """The old grouping key must no longer decide what a chain is."""

    def test_shared_source_event_alone_does_not_link_alerts(self):
        hits = [
            make_alert("a1", T0, host="h1", source_event="evt-X"),
            make_alert("a2", T0 + timedelta(hours=5), host="h2", source_event="evt-X"),
        ]
        chains, _ = run(hits)
        self.assertEqual(chain_sets(chains), [["a1"], ["a2"]])
        default_chains, _ = AttackChainCorrelator().correlate(hits)  # default min_chain_size=2
        self.assertEqual(default_chains, [])


class HostSessions(unittest.TestCase):
    def test_gap_boundary_is_inclusive(self):
        hits = [
            make_alert("a1", T0),
            make_alert("a2", T0 + minutes(30)),  # exactly host_gap -> linked
            make_alert("a3", T0 + minutes(61)),  # 31 minutes of silence -> new chain
        ]
        chains, _ = run(hits)
        self.assertEqual(chain_sets(chains), [["a1", "a2"], ["a3"]])

    def test_sessions_can_be_disabled(self):
        hits = [make_alert("a1", T0), make_alert("a2", T0 + minutes(5))]
        chains, _ = run(hits, enable_host_sessions=False)
        self.assertEqual(chain_sets(chains), [["a1"], ["a2"]])

    def test_different_hosts_never_share_a_session(self):
        hits = [make_alert("a1", T0, host="h1"), make_alert("a2", T0 + minutes(1), host="h2")]
        chains, _ = run(hits, enable_lateral_movement=False)
        self.assertEqual(chain_sets(chains), [["a1"], ["a2"]])


class ProcessLineage(unittest.TestCase):
    CFG = dict(enable_host_sessions=False, enable_lateral_movement=False)

    def test_parent_child_links_beyond_the_session_gap(self):
        hits = [
            make_alert("parent", T0, entity_id="P1"),
            make_alert("child", T0 + timedelta(hours=6), entity_id="P2", parent_id="P1"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["child", "parent"]])
        self.assertEqual(chains[0].evidence, {"lineage": 1})

    def test_grandchild_via_ancestry_list(self):
        hits = [
            make_alert("root", T0, entity_id="P1"),
            make_alert("deep", T0 + timedelta(hours=2), entity_id="P9", parent_id="P5", ancestry=["P5", "P3", "P1"]),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["deep", "root"]])

    def test_same_process_raising_two_alerts(self):
        hits = [make_alert("x1", T0, entity_id="P1"), make_alert("x2", T0 + timedelta(hours=3), entity_id="P1")]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["x1", "x2"]])

    def test_entity_ids_are_scoped_to_their_host(self):
        hits = [
            make_alert("a", T0, host="h1", entity_id="P1"),
            make_alert("b", T0 + minutes(1), host="h2", entity_id="P2", parent_id="P1"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["a"], ["b"]])

    def test_lineage_window_is_respected(self):
        hits = [
            make_alert("parent", T0, entity_id="P1"),
            make_alert("child", T0 + timedelta(hours=25), entity_id="P2", parent_id="P1"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["child"], ["parent"]])

    def test_lineage_window_boundary_is_inclusive_on_both_paths(self):
        window = timedelta(hours=2)
        for gap, linked in ((window, True), (window + timedelta(seconds=1), False)):
            same_process = [make_alert("x1", T0, entity_id="P1"), make_alert("x2", T0 + gap, entity_id="P1")]
            child_after = [make_alert("parent", T0, entity_id="P1"), make_alert("child", T0 + gap, entity_id="P2", parent_id="P1")]
            child_first = [make_alert("child", T0, entity_id="P2", parent_id="P1"), make_alert("parent", T0 + gap, entity_id="P1")]
            for hits in (same_process, child_after, child_first):
                chains, _ = run(hits, lineage_window=window, **self.CFG)
                self.assertEqual(len(chains), 1 if linked else 2, (gap, [ids(c) for c in chains]))

    def test_siblings_are_not_linked_merely_by_sharing_a_parent(self):
        hits = [
            make_alert("s1", T0, entity_id="C1", parent_id="P1"),
            make_alert("s2", T0 + timedelta(hours=2), entity_id="C2", parent_id="P1"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["s1"], ["s2"]])


class LateralMovement(unittest.TestCase):
    CFG = dict(enable_host_sessions=False)

    def test_outbound_connection_then_alert_on_target(self):
        hits = [
            make_alert("src", T0, host="h1", dst_ip="10.0.0.2"),
            make_alert("dst", T0 + minutes(5), host="h2"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["dst", "src"]])
        self.assertEqual(chains[0].evidence, {"lateral": 1})

    def test_inbound_connection_seen_from_the_target(self):
        hits = [
            make_alert("origin", T0, host="h1"),
            make_alert("target", T0 + minutes(5), host="h2", src_ip="10.0.0.1"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["origin", "target"]])

    def test_direction_and_window_matter(self):
        hits = [
            make_alert("early_target", T0, host="h2"),
            make_alert("src", T0 + minutes(5), host="h1", dst_ip="10.0.0.2"),  # target alerted BEFORE the hop
            make_alert("late_target", T0 + minutes(5) + minutes(31), host="h2"),  # beyond the lateral window
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(len(chains), 3)

    def test_ambiguous_addresses_are_ignored(self):
        hits = [
            make_alert("src", T0, host="h1", dst_ip="10.1.1.1"),
            make_alert("n1", T0 + minutes(1), host="h2", host_ips=["10.1.1.1"]),
            make_alert("n2", T0 + minutes(2), host="h3", host_ips=["10.1.1.1"]),  # same IP on two hosts
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(len(chains), 3)

    def test_loopback_is_never_evidence(self):
        hits = [
            make_alert("a", T0, host="h1", dst_ip="127.0.0.1"),
            make_alert("b", T0 + minutes(1), host="h2", host_ips=["127.0.0.1"]),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(len(chains), 2)

    def test_can_be_disabled(self):
        hits = [make_alert("src", T0, host="h1", dst_ip="10.0.0.2"), make_alert("dst", T0 + minutes(5), host="h2")]
        chains, _ = run(hits, enable_host_sessions=False, enable_lateral_movement=False)
        self.assertEqual(len(chains), 2)

    @staticmethod
    def _fan_in(clients):
        """``clients`` hosts each connect to a server (10.0.0.100) that alerts right afterwards."""
        hits = [
            make_alert(f"c{i}", T0 + minutes(i), host=f"c{i}", host_ips=[f"10.0.1.{i}"], dst_ip="10.0.0.100")
            for i in range(clients)
        ]
        hits.append(make_alert("hub", T0 + minutes(clients + 1), host="hub", host_ips=["10.0.0.100"]))
        return hits

    def test_hub_receiving_many_hosts_is_not_a_lateral_target(self):
        chains, _ = run(self._fan_in(6), **self.CFG)  # default max_lateral_fan is 5
        self.assertEqual(len(chains), 7)
        self.assertTrue(all(c.total_size == 1 for c in chains))

    def test_hub_guard_threshold_is_inclusive_and_configurable(self):
        chains, _ = run(self._fan_in(5), **self.CFG)
        self.assertEqual(chain_sets(chains), [sorted(["hub"] + [f"c{i}" for i in range(5)])])
        chains, _ = run(self._fan_in(6), max_lateral_fan=6, **self.CFG)
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].evidence, {"lateral": 6})

    def test_a_hub_that_alerts_often_cannot_slip_through_one_alert_at_a_time(self):
        hits = []
        for i in range(10):
            when = T0 + minutes(2 * i)
            hits.append(make_alert(f"c{i}", when, host=f"c{i}", host_ips=[f"10.0.1.{i}"], dst_ip="10.0.0.100"))
            hits.append(make_alert(f"hub{i}", when + minutes(1), host="hub", host_ips=["10.0.0.100"]))
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(len(chains), 20)  # every hub alert is the nearest alert after exactly one client

    def test_ipv4_mapped_ipv6_addresses_match_plain_ipv4(self):
        hits = [
            make_alert("src", T0, host="h1", dst_ip="::ffff:10.0.0.2"),
            make_alert("dst", T0 + minutes(5), host="h2"),
        ]
        chains, _ = run(hits, **self.CFG)
        self.assertEqual(chain_sets(chains), [["dst", "src"]])

    def test_ipv6_link_local_and_multicast_are_not_evidence(self):
        for ip in ("fe80::1", "ff02::1", "0.0.0.0", "127.0.0.1", "::1"):
            self.assertFalse(_usable_for_lateral(ip), ip)
        self.assertTrue(_usable_for_lateral("2001:db8::1"))

    def test_window_boundaries_are_inclusive(self):
        window = minutes(30)
        for gap, linked in ((window, True), (window + timedelta(seconds=1), False)):
            out = [make_alert("src", T0, host="h1", dst_ip="10.0.0.2"), make_alert("dst", T0 + gap, host="h2")]
            inb = [make_alert("origin", T0, host="h1"), make_alert("target", T0 + gap, host="h2", src_ip="10.0.0.1")]
            for hits in (out, inb):
                chains, _ = run(hits, **self.CFG)
                self.assertEqual(len(chains), 1 if linked else 2, (gap, [ids(c) for c in chains]))

    def test_hub_guard_does_not_touch_other_evidence(self):
        hits = self._fan_in(6)
        hits.append(make_alert("hub2", T0 + minutes(8), host="hub", host_ips=["10.0.0.100"]))
        chains, _ = run(hits, enable_host_sessions=True)
        self.assertEqual(
            chain_sets(chains), [["c0"], ["c1"], ["c2"], ["c3"], ["c4"], ["c5"], ["hub", "hub2"]]
        )


class EventTime(unittest.TestCase):
    def test_original_time_beats_alert_creation_time(self):
        created = T0 + timedelta(hours=5)  # one look-back run created all three alerts together
        hits = [
            make_alert("e1", created, original_time=T0),
            make_alert("e2", created + minutes(1), original_time=T0 + timedelta(hours=3)),
            make_alert("e3", created + minutes(2), original_time=T0 + minutes(10)),
        ]
        chains, _ = run(hits)
        self.assertEqual(chain_sets(chains), [["e1", "e3"], ["e2"]])

    def test_chain_is_ordered_by_event_time(self):
        hits = [
            make_alert("late", T0, original_time=T0 + minutes(20)),
            make_alert("early", T0 + minutes(1), original_time=T0 + minutes(5)),
            make_alert("mid", T0 + minutes(2), original_time=T0 + minutes(12)),
        ]
        chains, _ = run(hits)
        self.assertEqual(ids(chains[0]), ["early", "mid", "late"])

    def test_alerts_without_a_usable_timestamp_are_skipped_and_counted(self):
        bad_ts = make_alert("bad", T0)
        bad_ts["_source"]["@timestamp"] = "not-a-date"
        no_host = make_alert("nohost", T0)
        del no_host["_source"]["host"]
        _, stats = run([bad_ts, no_host, make_alert("ok", T0)])
        self.assertEqual((stats.skipped_no_timestamp, stats.skipped_no_host, stats.usable), (1, 1, 1))


class FieldShapes(unittest.TestCase):
    def test_flat_dotted_keys_are_understood(self):
        flat = []
        for doc_id, minute in (("f1", 0), ("f2", 5)):
            hit = make_alert(doc_id, T0 + minutes(minute))
            src = hit["_source"]
            hit["_source"] = {
                "@timestamp": src["@timestamp"],
                "host.id": "id-h1",
                "host.name": "h1",
                "process.entity_id": f"P{doc_id}",
                "kibana.alert.risk_score": 10,
            }
            flat.append(hit)
        chains, _ = run(flat)
        self.assertEqual(chain_sets(chains), [["f1", "f2"]])

    def test_host_name_is_case_insensitive_when_there_is_no_host_id(self):
        a, b = make_alert("a", T0), make_alert("b", T0 + minutes(1))
        for hit, name in ((a, "WIN-01"), (b, "win-01")):
            hit["_source"]["host"] = {"name": name}
        chains, _ = run([a, b])
        self.assertEqual(chain_sets(chains), [["a", "b"]])

    def test_name_only_alert_joins_the_host_that_owns_that_name(self):
        early = make_alert("early", T0, host="h1")
        early["_source"]["host"] = {"name": "H1"}  # a source that reports only the name, earliest
        a = make_alert("a", T0 + minutes(1), host="h1")  # carries host.id and host.name
        chains, _ = run([early, a])
        self.assertEqual(chain_sets(chains), [["a", "early"]])
        # one machine, one display name: the name reported beside the host's own id wins
        self.assertEqual(chains[0].hosts, ["h1"])

    def test_two_machines_sharing_a_name_stay_distinguishable_in_a_chain(self):
        a = make_alert("a", T0, dst_ip="10.0.0.2")
        b = make_alert("b", T0 + minutes(1))
        a["_source"]["host"] = {"id": "id-1", "name": "dup", "ip": ["10.0.0.1"]}
        b["_source"]["host"] = {"id": "id-2", "name": "dup", "ip": ["10.0.0.2"]}
        chains, _ = run([a, b], enable_host_sessions=False)
        self.assertEqual(chain_sets(chains), [["a", "b"]])
        self.assertEqual(chains[0].hosts, ["dup [id:id-1]", "dup [id:id-2]"])

    def test_timestamp_forms(self):
        expected = T0
        self.assertEqual(_parse_ts("2026-10-01T10:00:00"), expected)  # naive means UTC
        self.assertEqual(_parse_ts("2026-10-01T10:00:00Z"), expected)
        self.assertEqual(_parse_ts("2026-10-01T13:30:00+03:30"), expected)
        self.assertEqual(_parse_ts(int(T0.timestamp() * 1000)), expected)  # epoch millis
        self.assertEqual(_parse_ts(["2026-10-01T10:00:00Z", "ignored"]), expected)
        self.assertEqual(_parse_ts(T0.replace(tzinfo=None)), expected)

    def test_unusable_timestamps_are_none_not_exceptions(self):
        for junk in (None, "", "   ", "nope", True, {}, [], float("nan"), float("inf"),
                     "0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-05:00"):
            self.assertIsNone(_parse_ts(junk), repr(junk))

    def test_one_malformed_hit_never_aborts_the_run(self):
        bad_time = make_alert("bad_time", T0)
        bad_time["_source"]["@timestamp"] = "9999-12-31T23:59:59-05:00"
        huge_risk = make_alert("huge", T0 + minutes(1), risk=10 ** 400)
        nan_risk = make_alert("nan", T0 + minutes(2), risk=float("nan"))
        text_risk = make_alert("text", T0 + minutes(3), risk="high")
        weird = [None, 5, {"_id": "no_source"}, {"_id": "str_source", "_source": "x"}, {"_source": {}}]
        chains, stats = run([bad_time, huge_risk, nan_risk, text_risk] + weird)
        self.assertEqual(chain_sets(chains), [["huge", "nan", "text"]])
        self.assertEqual(chains[0].max_risk, 0.0)  # unusable risk scores count as zero
        # unusable time: the overflowing one plus the two hits that have an id but no usable _source
        self.assertEqual(stats.skipped_no_timestamp, 3)
        self.assertEqual(stats.skipped_invalid, 3)  # None, 5 and the hit without an _id

    def test_alias_merge_makes_lateral_evidence_unambiguous(self):
        src = make_alert("src", T0, host="h1", dst_ip="10.0.0.2")
        dst = make_alert("dst", T0 + minutes(5), host="h2")
        dst["_source"]["host"] = {"name": "h2", "ip": ["10.0.0.2"]}  # no host.id
        other = make_alert("other", T0 + minutes(180), host="h2")  # same machine, with host.id
        chains, _ = run([src, dst, other], enable_host_sessions=False)
        # without the alias the address 10.0.0.2 would belong to two "hosts" and be ignored
        self.assertEqual(chain_sets(chains), [["dst", "src"], ["other"]])

    def test_name_shared_by_two_host_ids_is_not_merged(self):
        a, b, c = make_alert("a", T0, host="x"), make_alert("b", T0 + minutes(1), host="x"), make_alert("c", T0 + minutes(2))
        a["_source"]["host"] = {"id": "id-1", "name": "dup"}
        b["_source"]["host"] = {"id": "id-2", "name": "dup"}
        c["_source"]["host"] = {"name": "dup"}
        chains, _ = run([a, b, c])
        self.assertEqual(chain_sets(chains), [["a"], ["b"], ["c"]])

    def test_tactics_from_flat_field_and_duplicates_collapsed(self):
        hit = make_alert("t", T0, tactic=None)
        hit["_source"]["kibana.alert.rule.threat.tactic.id"] = ["TA0001", "TA0001", "TA0004"]
        chains, _ = run([hit])
        self.assertEqual(chains[0].tactics, ["TA0001", "TA0004"])

    def test_one_tactic_reported_by_id_and_by_name_is_one_tactic(self):
        by_id = make_alert("i", T0, tactic="TA0002")
        by_name = make_alert("n", T0 + minutes(1), tactic="Execution")
        by_other_spelling = make_alert("o", T0 + minutes(2), tactic="defense_evasion")
        custom = make_alert("c", T0 + minutes(3), tactic="Custom Tactic")
        blank = make_alert("b", T0 + minutes(4), tactic="   ")
        chains, _ = run([by_id, by_name, by_other_spelling, custom, blank])
        self.assertEqual(chains[0].tactics, ["TA0002", "TA0005", "Custom Tactic"])

    def test_distinct_tactics_are_counted_after_that_normalisation(self):
        hits = [make_alert("i", T0, tactic="TA0002"), make_alert("n", T0 + minutes(1), tactic="Execution")]
        chains, stats = run(hits, min_chain_size=2, min_distinct_tactics=2)
        self.assertEqual(chains, [])
        self.assertEqual(stats.dropped_few_tactics, 1)


class SpanSplitAndKeys(unittest.TestCase):
    def test_long_running_chain_is_cut_at_max_span(self):
        hits = [make_alert(f"s{i:02d}", T0 + minutes(20 * i)) for i in range(31)]  # 10h, never a 30m gap
        chains, stats = run(hits, max_span=timedelta(hours=3))
        self.assertGreater(len(chains), 1)
        self.assertEqual(sum(c.total_size for c in chains), 31)
        for chain in chains:
            self.assertLessEqual(chain.last_ts - chain.first_ts, timedelta(hours=3))
            self.assertTrue(chain.to_bucket()["correlation"]["split_by_span"])
        self.assertEqual(stats.split_by_span, 1)

    def test_evidence_only_counts_links_inside_each_segment(self):
        hits = [make_alert(f"s{i:02d}", T0 + minutes(20 * i)) for i in range(31)]
        chains, _ = run(hits, max_span=timedelta(hours=3))
        # a run of n consecutive alerts has n-1 host-session links; the cut ones belong to no chain
        self.assertEqual(sum(c.evidence.get("host_session", 0) for c in chains), 31 - len(chains))

    def test_span_boundary_is_inclusive(self):
        hits = [make_alert(f"s{i:02d}", T0 + minutes(20 * i)) for i in range(10)]  # exactly 3h
        chains, _ = run(hits, max_span=timedelta(hours=3))
        self.assertEqual([c.total_size for c in chains], [10])
        hits.append(make_alert("s10", T0 + minutes(200)))
        chains, _ = run(hits, max_span=timedelta(hours=3))
        self.assertEqual(sorted(c.total_size for c in chains), [1, 10])

    def test_cutting_never_leaves_a_chain_internally_disconnected(self):
        hits = [make_alert("p", T0, entity_id="P1")]
        hits += [make_alert(f"f{i:02d}", T0 + minutes(20 * i)) for i in range(1, 37)]  # 12h of alerts
        hits.append(make_alert("c", T0 + minutes(500), entity_id="P2", parent_id="P1"))
        chains, stats = run(hits, max_span=timedelta(hours=3), lineage_window=timedelta(hours=12))
        self.assertEqual(sum(c.total_size for c in chains), 38)
        for chain in chains:
            # n alerts need at least n-1 distinct links to be connected at all
            self.assertGreaterEqual(sum(chain.evidence.values()), chain.total_size - 1, ids(chain))
            self.assertTrue(chain.split_by_span)
        self.assertEqual(stats.split_by_span, 1)

    def test_strong_pair_is_never_separated_by_the_span_cut(self):
        hits = [make_alert("p", T0, entity_id="P1")]
        hits += [make_alert(f"f{i:02d}", T0 + minutes(20 * i)) for i in range(1, 30)]
        hits.append(make_alert("c", T0 + minutes(600), entity_id="P2", parent_id="P1"))  # 10h after its parent
        chains, _ = run(hits, max_span=timedelta(hours=3), lineage_window=timedelta(hours=12))
        self.assertGreater(len(chains), 1)
        owner = next(c for c in chains if "p" in ids(c))
        self.assertIn("c", ids(owner))  # soft limit: the lineage pair outranks max_span
        self.assertGreater(owner.last_ts - owner.first_ts, timedelta(hours=3))
        self.assertEqual(owner.evidence.get("lineage"), 1)
        self.assertEqual(sum(c.total_size for c in chains), 31)  # nothing lost or duplicated

    def test_chain_keys_are_stable_and_order_independent(self):
        hits = [make_alert(f"k{i}", T0 + minutes(5 * i)) for i in range(6)]
        shuffled = list(hits)
        random.Random(7).shuffle(shuffled)
        first, _ = run(hits)
        second, _ = run(shuffled)
        self.assertEqual([c.key for c in first], [c.key for c in second])

    def test_chain_key_survives_the_chain_growing(self):
        hits = [make_alert(f"k{i}", T0 + minutes(5 * i)) for i in range(3)]
        before, _ = run(hits)
        after, _ = run(hits + [make_alert("k3", T0 + minutes(20))])
        self.assertEqual(before[0].key, after[0].key)
        self.assertEqual(after[0].total_size, 4)

    def test_duplicate_hits_are_collapsed(self):
        hit = make_alert("dup", T0)
        chains, stats = run([hit, hit])
        self.assertEqual((chains[0].total_size, stats.skipped_duplicate), (1, 1))


class FilteringRankingTruncation(unittest.TestCase):
    def test_default_drops_single_alert_chains_and_few_tactics_is_configurable(self):
        hits = [make_alert("solo", T0, host="h1"), make_alert("p1", T0, host="h2"), make_alert("p2", T0 + minutes(1), host="h2")]
        chains, stats = AttackChainCorrelator().correlate(hits)
        self.assertEqual(chain_sets(chains), [["p1", "p2"]])
        self.assertEqual(stats.dropped_too_small, 1)
        chains, stats = run(hits, min_chain_size=2, min_distinct_tactics=2)
        self.assertEqual(chains, [])
        self.assertEqual(stats.dropped_few_tactics, 1)

    def test_more_tactics_outrank_more_risk_and_size(self):
        loud = [make_alert(f"l{i}", T0 + minutes(i), host="h1", risk=99, tactic="TA0002") for i in range(5)]
        broad = [
            make_alert("b1", T0, host="h2", risk=10, tactic="TA0001"),
            make_alert("b2", T0 + minutes(1), host="h2", risk=10, tactic="TA0003"),
            make_alert("b3", T0 + minutes(2), host="h2", risk=10, tactic="TA0004"),
        ]
        chains, _ = run(loud + broad)
        self.assertEqual(ids(chains[0])[0], "b1")

    def test_max_chains_caps_the_result(self):
        hits = [make_alert(f"c{i}", T0, host=f"h{i}") for i in range(5)]
        chains, stats = run(hits, max_chains=2)
        self.assertEqual((len(chains), stats.returned), (2, 2))

    def test_truncation_keeps_anchor_tactic_coverage_and_time_order(self):
        hits = [make_alert("a0", T0, tactic="TA1", risk=10)]
        hits += [make_alert(f"a{i}", T0 + minutes(i), tactic="TA2", risk=89 + i) for i in range(1, 5)]
        hits.append(make_alert("a5", T0 + minutes(5), tactic="TA3", risk=20))
        chains, _ = run(hits, max_chain_size=3)
        chain = chains[0]
        self.assertEqual(ids(chain), ["a0", "a4", "a5"])
        self.assertEqual(chain.total_size, 6)
        bucket = chain.to_bucket()
        self.assertTrue(bucket["correlation"]["truncated"])
        self.assertEqual(bucket["doc_count"], 6)

    def test_evidence_counts_every_kind_of_link_independently(self):
        linked = [
            make_alert("p", T0, entity_id="P1"),
            make_alert("c", T0 + minutes(1), entity_id="P2", parent_id="P1"),
        ]
        chains, _ = run(linked)
        # the pair is also consecutive on one host, so both kinds of evidence exist
        self.assertEqual(chains[0].evidence, {"lineage": 1, "host_session": 1})
        self.assertEqual(chains[0].strong_links, 1)
        self.assertEqual(list(chains[0].evidence), sorted(chains[0].evidence))  # stable key order
        self.assertFalse(chains[0].to_bucket()["correlation"]["weak_only"])

        chains, _ = run(linked, enable_host_sessions=False)
        self.assertEqual(chains[0].evidence, {"lineage": 1})

        weak = [make_alert("w1", T0), make_alert("w2", T0 + minutes(1))]
        chains, _ = run(weak)
        self.assertEqual(chains[0].evidence, {"host_session": 1})
        self.assertTrue(chains[0].to_bucket()["correlation"]["weak_only"])


class LinksAndHostKeys(unittest.TestCase):
    """What the graph is built from: the evidence links and each alert's host identity."""

    def test_links_name_both_alerts_the_reason_and_run_from_earlier_to_later(self):
        hits = [
            make_alert("child", T0 + minutes(1), entity_id="P2", parent_id="P1"),  # listed first on purpose
            make_alert("parent", T0, entity_id="P1"),
        ]
        chains, _ = run(hits)
        self.assertEqual(
            chains[0].links,
            [("parent", "child", "host_session"), ("parent", "child", "lineage")],
        )

    def test_one_link_per_evidence_and_the_counts_agree(self):
        hits = [
            make_alert("p", T0, entity_id="P1"),
            make_alert("c", T0 + minutes(1), entity_id="P2", parent_id="P1"),
            make_alert("d", T0 + minutes(2), entity_id="P3", parent_id="P2"),
        ]
        chains, _ = run(hits)
        chain = chains[0]
        self.assertEqual(len(chain.links), sum(chain.evidence.values()))
        self.assertEqual(len(set(chain.links)), len(chain.links))
        for source, target, reason in chain.links:
            self.assertIn(reason, chain.evidence)
            self.assertLess(ids(chain).index(source), ids(chain).index(target))

    def test_links_never_leave_the_chain(self):
        hits = [
            make_alert("a1", T0, host="h1"),
            make_alert("a2", T0 + minutes(1), host="h1"),
            make_alert("b1", T0 + timedelta(hours=9), host="h2"),
            make_alert("b2", T0 + timedelta(hours=9, minutes=1), host="h2"),
        ]
        chains, _ = run(hits)
        self.assertEqual(len(chains), 2)
        for chain in chains:
            members = set(ids(chain))
            for source, target, _reason in chain.links:
                self.assertTrue({source, target} <= members)

    def test_a_truncated_chain_keeps_only_links_between_the_alerts_it_returns(self):
        hits = [make_alert(f"a{i}", T0 + minutes(i), tactic=f"TA{i}", risk=10 + i) for i in range(6)]
        chains, _ = run(hits, max_chain_size=3)
        chain = chains[0]
        self.assertTrue(chain.truncated)
        members = set(ids(chain))
        self.assertEqual(len(members), 3)
        self.assertTrue(chain.links)
        for source, target, _reason in chain.links:
            self.assertTrue({source, target} <= members)
        # the evidence counts still describe the whole chain
        self.assertEqual(chain.evidence, {"host_session": 5})

    def test_lateral_links_are_reported_with_their_reason(self):
        hits = [
            make_alert("src", T0, host="h1", dst_ip="10.0.0.2"),
            make_alert("dst", T0 + minutes(5), host="h2"),
        ]
        chains, _ = run(hits, enable_host_sessions=False)
        self.assertEqual(chains[0].links, [("src", "dst", "lateral")])

    def test_host_keys_identify_every_returned_alert(self):
        hits = [make_alert("a", T0, host="h1"), make_alert("b", T0 + minutes(1), host="h1")]
        chains, _ = run(hits)
        self.assertEqual(chains[0].host_keys, {"a": "id:id-h1", "b": "id:id-h1"})

    def test_a_name_only_alert_gets_the_key_of_the_host_that_owns_the_name(self):
        early = make_alert("early", T0, host="h1")
        early["_source"]["host"] = {"name": "H1"}
        later = make_alert("later", T0 + minutes(1), host="h1")
        chains, _ = run([early, later])
        self.assertEqual(chains[0].host_keys, {"early": "id:id-h1", "later": "id:id-h1"})

    def test_a_name_only_host_without_any_id_is_keyed_by_its_lower_cased_name(self):
        a = make_alert("a", T0)
        a["_source"]["host"] = {"name": "WIN-01"}
        chains, _ = run([a])
        self.assertEqual(chains[0].host_keys, {"a": "name:win-01"})

    def test_the_bucket_carries_links_and_host_keys(self):
        hits = [make_alert("p", T0, entity_id="P1"), make_alert("c", T0 + minutes(1), entity_id="P2", parent_id="P1")]
        chains, _ = run(hits, enable_host_sessions=False)
        correlation = chains[0].to_bucket()["correlation"]
        self.assertEqual(correlation["links"], [{"source": "p", "target": "c", "reason": "lineage"}])
        self.assertEqual(correlation["host_keys"], {"p": "id:id-h1", "c": "id:id-h1"})

    def test_links_are_deterministic_for_any_input_order(self):
        hits = [
            make_alert("p", T0, entity_id="P1"),
            make_alert("c", T0 + minutes(1), entity_id="P2", parent_id="P1"),
            make_alert("d", T0 + minutes(2), entity_id="P3", parent_id="P2"),
            make_alert("e", T0 + minutes(3), host="h2"),
        ]
        reference = [c.links for c in run(hits)[0]]
        rng = random.Random(7)
        for _ in range(10):
            shuffled = hits[:]
            rng.shuffle(shuffled)
            self.assertEqual([c.links for c in run(shuffled)[0]], reference)


class BucketContract(unittest.TestCase):
    def test_bucket_matches_what_the_transformer_reads(self):
        hits = [make_alert("a", T0), make_alert("b", T0 + minutes(1))]
        chains, _ = run(hits)
        bucket = chains[0].to_bucket()
        self.assertEqual(set(bucket) >= {"key", "doc_count", "alerts_in_chain", "correlation"}, True)
        returned = bucket["alerts_in_chain"]["hits"]["hits"]
        self.assertEqual([h["_id"] for h in returned], ["a", "b"])
        self.assertIs(returned[0], hits[0])  # raw hits are passed through untouched
        self.assertEqual(bucket["correlation"]["first_event_time"], T0.isoformat())


class ConfigTests(unittest.TestCase):
    def test_defaults_when_settings_do_not_define_chain_options(self):
        self.assertEqual(CorrelationConfig.from_settings(SimpleNamespace()), CorrelationConfig())

    def test_values_are_read_from_settings(self):
        cfg = CorrelationConfig.from_settings(
            SimpleNamespace(
                CHAIN_HOST_GAP_MINUTES=10, CHAIN_MIN_SIZE=3, CHAIN_ENABLE_LATERAL=False, CHAIN_MAX_LATERAL_FAN=9
            )
        )
        self.assertEqual(cfg.host_gap, timedelta(minutes=10))
        self.assertEqual(cfg.min_chain_size, 3)
        self.assertEqual(cfg.max_lateral_fan, 9)
        self.assertFalse(cfg.enable_lateral_movement)

    def test_defaults_are_conservative(self):
        cfg = CorrelationConfig()
        self.assertEqual((cfg.max_lateral_fan, cfg.min_distinct_tactics, cfg.min_chain_size), (5, 0, 2))

    def test_invalid_values_are_rejected(self):
        with self.assertRaises(ValueError):
            CorrelationConfig(host_gap=timedelta(0))
        with self.assertRaises(ValueError):
            CorrelationConfig(min_chain_size=0)
        with self.assertRaises(ValueError):
            CorrelationConfig(max_lateral_fan=0)
        with self.assertRaises(ValueError):
            CorrelationConfig(min_distinct_tactics=-1)
        with self.assertRaises(ValueError):
            AttackChainCorrelator().correlate([], max_chains=0)


if __name__ == "__main__":
    unittest.main()
