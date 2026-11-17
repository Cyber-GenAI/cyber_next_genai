"""Tests for ``utils/uris.py``: identifiers must be stable, unambiguous and injection-proof."""
import unittest
from urllib.parse import unquote

from cyber_attack_chain.config.constants import DEFAULT_SEPSES_BASE_URI
from cyber_attack_chain.utils.uris import MAX_SEGMENT_LENGTH, make_uri, normalize_base_uri, quote_segment

BASE = "https://w3id.org/sepses/vocab/event/log#"


class NormalizeBaseUri(unittest.TestCase):
    def test_a_separator_is_added_when_missing(self):
        self.assertEqual(normalize_base_uri("https://example.org/vocab"), "https://example.org/vocab#")

    def test_existing_separators_are_kept(self):
        self.assertEqual(normalize_base_uri("https://example.org/vocab#"), "https://example.org/vocab#")
        self.assertEqual(normalize_base_uri("https://example.org/vocab/"), "https://example.org/vocab/")
        self.assertEqual(normalize_base_uri("  http://example.org/v#  "), "http://example.org/v#")

    def test_the_default_is_already_normal(self):
        self.assertEqual(normalize_base_uri(DEFAULT_SEPSES_BASE_URI), DEFAULT_SEPSES_BASE_URI)

    def test_bad_values_are_rejected(self):
        for bad in ("", "   ", "ftp://example.org/v", "example.org/v", "w3id.org"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    normalize_base_uri(bad)


class QuoteSegment(unittest.TestCase):
    def test_delimiters_cannot_leak_into_the_identifier(self):
        for hostile in ("a/b", "a#b", "a?b", "a b", "a\\b", "C:\\Windows\\cmd.exe", "../../etc/passwd", "a%2Fb"):
            with self.subTest(value=hostile):
                quoted = quote_segment(hostile)
                for char in "/#? \\":
                    self.assertNotIn(char, quoted)
                self.assertEqual(unquote(quoted), hostile)  # nothing is lost

    def test_readable_characters_survive(self):
        self.assertEqual(quote_segment("id:abc-123_x.y"), "id:abc-123_x.y")
        self.assertEqual(quote_segment("alice@corp"), "alice@corp")

    def test_non_strings_and_unicode(self):
        self.assertEqual(quote_segment(1234), "1234")
        self.assertEqual(unquote(quote_segment("سیستم/کاربر")), "سیستم/کاربر")

    def test_short_values_are_never_shortened(self):
        value = "x" * MAX_SEGMENT_LENGTH
        self.assertEqual(quote_segment(value), value)

    def test_long_values_are_cut_but_stay_distinct(self):
        a = "/very/long/" + "a" * 2000 + "/one"
        b = "/very/long/" + "a" * 2000 + "/two"
        qa, qb = quote_segment(a), quote_segment(b)
        self.assertLessEqual(len(qa), MAX_SEGMENT_LENGTH)
        self.assertLessEqual(len(qb), MAX_SEGMENT_LENGTH)
        self.assertNotEqual(qa, qb)
        self.assertEqual(qa, quote_segment(a))  # stable
        self.assertRegex(qa, r"~[0-9a-f]{16}$")

    def test_a_cut_never_lands_inside_a_percent_escape(self):
        for offset in range(0, 8):  # slide the cut point across escape boundaries
            value = "a" * offset + "/" * 1000
            quoted = quote_segment(value)
            body = quoted.rsplit("~", 1)[0]
            # only whole "%2F" escapes (and the leading letters) may remain before the digest
            self.assertRegex(body, r"^(?:a|%2F)*$", f"offset {offset}")

    def test_the_limit_can_be_set_per_call(self):
        self.assertLessEqual(len(quote_segment("z" * 200, max_length=50)), 50)


class MakeUri(unittest.TestCase):
    def test_shape(self):
        self.assertEqual(make_uri(BASE, "LogEvent", "abc"), BASE + "LogEvent/abc")
        self.assertEqual(make_uri(BASE, "Process", "id:h1", "ent-1"), BASE + "Process/id:h1/ent-1")

    def test_base_without_a_separator_is_repaired(self):
        self.assertEqual(
            make_uri("https://w3id.org/sepses/vocab/event/log", "Host", "id:h1"),
            "https://w3id.org/sepses/vocab/event/log#Host/id:h1",
        )

    def test_segments_are_encoded_independently(self):
        uri = make_uri(BASE, "File", "id:h1", "C:\\Windows\\System32\\cmd.exe")
        self.assertEqual(uri, BASE + "File/id:h1/C:%5CWindows%5CSystem32%5Ccmd.exe")
        self.assertEqual(uri.count("/"), BASE.count("/") + 2)  # class + one separator between segments

    def test_different_values_give_different_uris(self):
        self.assertNotEqual(make_uri(BASE, "User", "a/b"), make_uri(BASE, "User", "a", "b"))

    def test_at_least_one_segment_is_required(self):
        with self.assertRaises(ValueError):
            make_uri(BASE, "Host")

    def test_a_bad_base_is_rejected(self):
        with self.assertRaises(ValueError):
            make_uri("not-a-uri", "Host", "x")


if __name__ == "__main__":
    unittest.main()
