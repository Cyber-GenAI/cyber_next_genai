"""Tests for ``utils/credentials.py``."""
import unittest

from pydantic import SecretStr

from cyber_attack_chain.utils.credentials import mask_url, reveal


class Reveal(unittest.TestCase):
    def test_a_secret_is_unwrapped(self):
        self.assertEqual(reveal(SecretStr("hunter2")), "hunter2")

    def test_plain_text_and_none_pass_through(self):
        self.assertEqual(reveal("plain"), "plain")
        self.assertIsNone(reveal(None))

    def test_the_wrapper_itself_never_shows_the_value(self):
        self.assertNotIn("hunter2", repr(SecretStr("hunter2")))
        self.assertNotIn("hunter2", str(SecretStr("hunter2")))


class MaskUrl(unittest.TestCase):
    def test_the_password_is_hidden_and_the_rest_kept(self):
        self.assertEqual(mask_url("bolt://neo4j:secret@localhost:7687"), "bolt://neo4j:***@localhost:7687")

    def test_scheme_path_query_and_fragment_survive(self):
        self.assertEqual(
            mask_url("neo4j+s://u:pw@db.example.com:7687/data?x=1#top"),
            "neo4j+s://u:***@db.example.com:7687/data?x=1#top",
        )

    def test_a_url_without_a_password_is_unchanged(self):
        for url in ("bolt://localhost:7687", "bolt://neo4j@localhost:7687", "https://es.example.com:9200/elastic"):
            self.assertEqual(mask_url(url), url)

    def test_a_password_that_contains_an_at_sign_is_still_hidden_completely(self):
        masked = mask_url("bolt://neo4j:p@ss:word@host:7687")
        self.assertEqual(masked, "bolt://neo4j:***@host:7687")
        self.assertNotIn("ss", masked)

    def test_an_ipv6_host_keeps_its_brackets(self):
        self.assertEqual(mask_url("bolt://u:pw@[::1]:7687"), "bolt://u:***@[::1]:7687")

    def test_an_empty_password_is_masked_too(self):
        self.assertEqual(mask_url("bolt://neo4j:@host"), "bolt://neo4j:***@host")

    def test_none_is_empty_and_a_non_string_is_converted(self):
        self.assertEqual(mask_url(None), "")
        self.assertEqual(mask_url(7687), "7687")

    def test_text_that_is_not_a_url_is_returned_as_given(self):
        self.assertEqual(mask_url("not a url"), "not a url")

    def test_an_unparseable_url_is_not_echoed(self):
        masked = mask_url("bolt://user:secret@[::1")  # unbalanced bracket: urlsplit raises ValueError
        self.assertNotIn("secret", masked)


if __name__ == "__main__":
    unittest.main()
