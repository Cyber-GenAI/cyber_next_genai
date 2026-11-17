"""Tests for the timestamp and integer reading of ``utils/alert_fields.py``, which must behave the same on every Python version."""
import random
import re
import unittest
from datetime import datetime, timedelta, timezone

from cyber_attack_chain.utils.alert_fields import _canonical_iso, parse_ts, to_int, to_iso

UTC = timezone.utc
NOON = datetime(2026, 10, 1, 12, 0, 0, tzinfo=UTC)

# the only shape ``datetime.fromisoformat`` reads on Python 3.10
PY310_SHAPE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{6})?([+-]\d{2}:\d{2})?$")


class IntegerReading(unittest.TestCase):
    """Integers are read exactly and never wider than the 64 bits Neo4j stores (a wider one would fail a whole chain)."""

    def test_numbers_in_their_usual_spellings(self):
        for given, expected in ((4242, 4242), ("4242", 4242), (4242.9, 4242), ([7, 8], 7), (-5, -5), ("12.0", 12), (0, 0)):
            self.assertEqual(to_int(given), expected, given)

    def test_what_is_not_a_number_is_none(self):
        for given in (None, True, False, "", "abc", [], float("nan"), float("inf"), float("-inf"), {}, object()):
            self.assertIsNone(to_int(given), repr(given))

    def test_the_64_bit_range_is_exact_and_nothing_wider_comes_through(self):
        self.assertEqual(to_int(2**63 - 1), 2**63 - 1)  # an int is not rounded through a float
        self.assertEqual(to_int(-(2**63)), -(2**63))
        for given in (2**63, -(2**63) - 1, 2**70, 1e30, "1e30", "99999999999999999999", [2**70]):
            self.assertIsNone(to_int(given), repr(given))


class CanonicalSpelling(unittest.TestCase):
    def test_a_fraction_is_padded_or_cut_to_microseconds(self):
        for given, expected in (
            ("2026-10-01T12:00:00.1Z", "2026-10-01T12:00:00.100000+00:00"),
            ("2026-10-01T12:00:00.12Z", "2026-10-01T12:00:00.120000+00:00"),
            ("2026-10-01T12:00:00.123Z", "2026-10-01T12:00:00.123000+00:00"),
            ("2026-10-01T12:00:00.123456Z", "2026-10-01T12:00:00.123456+00:00"),
            ("2026-10-01T12:00:00.123456789Z", "2026-10-01T12:00:00.123456+00:00"),
            ("2026-10-01T12:00:00,5Z", "2026-10-01T12:00:00.500000+00:00"),
        ):
            self.assertEqual(_canonical_iso(given), expected, given)

    def test_the_zone_is_written_plus_hh_mm(self):
        for given, expected in (
            ("2026-10-01T12:00:00Z", "2026-10-01T12:00:00+00:00"),
            ("2026-10-01T12:00:00z", "2026-10-01T12:00:00+00:00"),
            ("2026-10-01T12:00:00+03:30", "2026-10-01T12:00:00+03:30"),
            ("2026-10-01T12:00:00+0330", "2026-10-01T12:00:00+03:30"),
            ("2026-10-01T12:00:00-05", "2026-10-01T12:00:00-05:00"),
            ("2026-10-01T12:00:00 +01:00", "2026-10-01T12:00:00+01:00"),
        ):
            self.assertEqual(_canonical_iso(given), expected, given)

    def test_missing_seconds_and_a_space_separator_are_filled_in(self):
        self.assertEqual(_canonical_iso("2026-10-01 12:00"), "2026-10-01T12:00:00")
        self.assertEqual(_canonical_iso("2026-10-01 12:00:05"), "2026-10-01T12:00:05")

    def test_text_of_another_shape_is_left_alone(self):
        for text in ("2026-10-01", "now-1d", "not a time", "", "2026-10-01T12", "12:00:00"):
            self.assertEqual(_canonical_iso(text), text)

    def test_whatever_comes_out_is_in_the_shape_python_3_10_reads(self):
        generator = random.Random(2026)
        for _ in range(300):
            fraction = "".join(generator.choice("0123456789") for _ in range(generator.randint(0, 9)))
            zone = generator.choice(["Z", "z", "+00:00", "+0330", "-05", "-08:00", "+0545", ""])
            text = f"2026-1{generator.randint(0, 2)}-1{generator.randint(0, 9)}T0{generator.randint(0, 9)}:3{generator.randint(0, 9)}:1{generator.randint(0, 9)}"
            if fraction:
                text += "." + fraction
            text += zone
            self.assertRegex(_canonical_iso(text), PY310_SHAPE, text)


class ParseTimestamps(unittest.TestCase):
    def test_what_elasticsearch_and_neo4j_write(self):
        for text, microsecond in (
            ("2026-10-01T12:00:00Z", 0),
            ("2026-10-01T12:00:00.123Z", 123000),
            ("2026-10-01T12:00:00.123456Z", 123456),
            ("2026-10-01T12:00:00.123456789Z", 123456),  # nanoseconds: Neo4j's toString, date_nanos fields
            ("2026-10-01T12:00:00.5+00:00", 500000),
        ):
            self.assertEqual(parse_ts(text), NOON.replace(microsecond=microsecond), text)

    def test_offsets_are_converted_to_utc(self):
        for text in ("2026-10-01T15:30:00+03:30", "2026-10-01T15:30:00+0330", "2026-10-01T07:00:00-05", "2026-10-01T07:00:00-05:00"):
            parsed = parse_ts(text)
            self.assertEqual(parsed.utcoffset(), timedelta(0), text)
        self.assertEqual(parse_ts("2026-10-01T15:30:00+03:30"), NOON)
        self.assertEqual(parse_ts("2026-10-01T15:30:00+0330"), NOON)
        self.assertEqual(parse_ts("2026-10-01T07:00:00-05"), NOON)
        self.assertEqual(parse_ts("2026-10-01T07:00:00-05:00"), NOON)

    def test_a_time_without_a_zone_is_utc(self):
        self.assertEqual(parse_ts("2026-10-01T12:00:00"), NOON)
        self.assertEqual(parse_ts("2026-10-01 12:00:00"), NOON)
        self.assertEqual(parse_ts("2026-10-01T12:00"), NOON)

    def test_a_date_alone_is_midnight_utc(self):
        self.assertEqual(parse_ts("2026-10-01"), datetime(2026, 10, 1, tzinfo=UTC))

    def test_surrounding_blanks_are_ignored(self):
        self.assertEqual(parse_ts("  2026-10-01T12:00:00Z \n"), NOON)

    def test_epoch_milliseconds_datetimes_and_lists(self):
        self.assertEqual(parse_ts(int(NOON.timestamp() * 1000)), NOON)
        self.assertEqual(parse_ts(NOON), NOON)
        self.assertEqual(parse_ts(NOON.replace(tzinfo=None)), NOON)
        self.assertEqual(parse_ts(["2026-10-01T12:00:00Z", "ignored"]), NOON)

    def test_what_is_not_a_time_is_none(self):
        for junk in (None, "", "  ", "yesterday", "now-1d", "2026-13-01T00:00:00Z", "2026-10-01T25:00:00Z",
                     "2026-10-01T12:00:60Z", True, [], {}, object(), float("nan"), float("inf")):
            self.assertIsNone(parse_ts(junk), repr(junk))

    def test_an_absurdly_long_string_is_refused_without_being_parsed(self):
        self.assertIsNone(parse_ts("2026-10-01T12:00:00." + "1" * 5000 + "Z"))
        self.assertIsNone(parse_ts("9" * 100_000))

    def test_every_fraction_length_and_zone_spelling_gives_the_same_instant(self):
        generator = random.Random(7)
        for _ in range(200):
            moment = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=generator.randint(0, 300 * 86400))
            digits = generator.randint(0, 9)
            fraction = "".join(generator.choice("0123456789") for _ in range(digits))
            text = moment.strftime("%Y-%m-%dT%H:%M:%S") + (f".{fraction}" if fraction else "") + generator.choice(["Z", "+00:00", "+0000", "-00"])
            expected = moment.replace(microsecond=int((fraction + "000000")[:6]) if fraction else 0)
            self.assertEqual(parse_ts(text), expected, text)


class Formatting(unittest.TestCase):
    def test_the_iso_form_is_utc_and_what_cypher_reads(self):
        self.assertEqual(to_iso(NOON), "2026-10-01T12:00:00+00:00")
        self.assertEqual(to_iso(datetime(2026, 10, 1, 15, 30, tzinfo=timezone(timedelta(hours=3, minutes=30)))), "2026-10-01T12:00:00+00:00")
        self.assertEqual(to_iso(NOON.replace(tzinfo=None)), "2026-10-01T12:00:00+00:00")
        self.assertIsNone(to_iso(None))

    def test_what_is_written_can_be_read_back(self):
        moment = NOON.replace(microsecond=123456)
        self.assertEqual(parse_ts(to_iso(moment)), moment)


if __name__ == "__main__":
    unittest.main()
