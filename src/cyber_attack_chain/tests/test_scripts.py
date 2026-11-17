"""
Tests for the shell scripts in ``scripts/``: they run for real, under ``bash``, with stand-ins for
``attack-chain`` and ``docker`` that record how they were called and answer as scripted.  Each run has a
``PATH`` of its own that holds only symbolic links to the few system tools the scripts use, so a real
``attack-chain`` or ``docker`` on the developer's machine can neither interfere nor be started.

Skipped where there is no ``bash`` or no source tree (``scripts/`` next to ``src/``).
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import cyber_attack_chain

ROOT = Path(cyber_attack_chain.__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
BASH = shutil.which("bash")
TOOLS = ("bash", "sed", "tail", "head", "sleep", "cat", "cp", "chmod", "mv", "dirname", "mkdir", "rm", "env")

FAKE_ATTACK_CHAIN = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_DIR/calls.log"
if [[ "${1:-} ${2:-}" == "schema init" ]]; then
  code=0
  if [[ -s "$FAKE_DIR/codes" ]]; then
    code="$(head -n 1 "$FAKE_DIR/codes")"
    tail -n +2 "$FAKE_DIR/codes" > "$FAKE_DIR/codes.next"
    mv "$FAKE_DIR/codes.next" "$FAKE_DIR/codes"
  fi
  exit "$code"
fi
exit "${FAKE_STATUS_CODE:-0}"
"""

FAKE_DOCKER = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_DIR/calls.log"
if [[ "${1:-} ${2:-}" == "compose version" ]]; then
  [[ -e "$FAKE_DIR/no-compose" ]] && exit 1
  exit 0
fi
exit 0
"""


@unittest.skipUnless(BASH and os.name == "posix" and SCRIPTS.is_dir(), "needs bash and the source tree")
class ScriptCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)
        self.fake = self.tmp / "fake"
        self.fake.mkdir()
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for tool in TOOLS:
            found = shutil.which(tool)
            if found:
                (self.bin / tool).symlink_to(found)

    def install(self, name, text):
        path = self.bin / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def run_script(self, script, *args, **env):
        environment = {"PATH": str(self.bin), "FAKE_DIR": str(self.fake), "HOME": str(self.tmp)}
        environment.update({key: str(value) for key, value in env.items()})
        return subprocess.run(
            [str(BASH), str(script), *args], env=environment, capture_output=True, text=True, timeout=60, cwd=str(self.tmp)
        )

    def calls(self):
        log = self.fake / "calls.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


class SetupNeo4j(ScriptCase):
    SCRIPT = SCRIPTS / "setup_neo4j.sh"

    def setUp(self):
        super().setUp()
        self.install("attack-chain", FAKE_ATTACK_CHAIN)

    def scripted(self, *codes):
        (self.fake / "codes").write_text("".join(f"{code}\n" for code in codes), encoding="utf-8")

    def test_it_creates_the_schema_and_shows_its_status(self):
        result = self.run_script(self.SCRIPT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["schema init --target neo4j", "schema status --target neo4j"])

    def test_it_waits_until_neo4j_accepts_the_schema(self):
        self.scripted(1, 1, 0)
        result = self.run_script(self.SCRIPT, SETUP_INTERVAL=0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), ["schema init --target neo4j"] * 3 + ["schema status --target neo4j"])
        self.assertIn("not ready yet", result.stderr)

    def test_it_gives_up_after_the_timeout(self):
        self.scripted(*([1] * 50))
        result = self.run_script(self.SCRIPT, SETUP_INTERVAL=0, SETUP_TIMEOUT=0)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.calls(), ["schema init --target neo4j"])  # tried once, no status afterwards
        self.assertIn("did not accept the schema within 0s", result.stderr)

    def test_a_configuration_problem_is_not_retried(self):
        self.scripted(2, 0)
        result = self.run_script(self.SCRIPT, SETUP_INTERVAL=0)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.calls(), ["schema init --target neo4j"])
        self.assertIn("fix .env", result.stderr)

    def test_an_interrupt_ends_it_at_once(self):
        self.scripted(130, 0)
        result = self.run_script(self.SCRIPT, SETUP_INTERVAL=0)
        self.assertEqual(result.returncode, 130)
        self.assertEqual(self.calls(), ["schema init --target neo4j"])

    def test_an_incomplete_schema_is_reported_by_the_exit_code(self):
        result = self.run_script(self.SCRIPT, FAKE_STATUS_CODE=1)
        self.assertEqual(result.returncode, 1)

    def test_without_attack_chain_it_says_how_to_install_it(self):
        (self.bin / "attack-chain").unlink()
        result = self.run_script(self.SCRIPT)
        self.assertEqual(result.returncode, 2)
        self.assertIn("pip install -e .", result.stderr)

    def test_the_waiting_times_must_be_numbers(self):
        for bad in ("soon", "-1", "1.5", "5s"):
            with self.subTest(timeout=bad):
                self.assertEqual(self.run_script(self.SCRIPT, SETUP_TIMEOUT=bad).returncode, 2)
            with self.subTest(interval=bad):
                self.assertEqual(self.run_script(self.SCRIPT, SETUP_INTERVAL=bad).returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_a_blank_waiting_time_means_the_default(self):
        self.assertEqual(self.run_script(self.SCRIPT, SETUP_TIMEOUT="", SETUP_INTERVAL="").returncode, 0)


class InstallsNeo4j(ScriptCase):
    def setUp(self):
        super().setUp()
        self.install("docker", FAKE_DOCKER)
        self.repo = self.tmp / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        shutil.copy(SCRIPTS / "installs_neo4j.sh", self.repo / "scripts" / "installs_neo4j.sh")
        shutil.copy(ROOT / ".env.example", self.repo / ".env.example")
        self.script = self.repo / "scripts" / "installs_neo4j.sh"

    def env_file(self, text):
        (self.repo / ".env").write_text(text, encoding="utf-8")

    def test_a_first_run_creates_a_private_env_file_and_asks_for_a_password(self):
        result = self.run_script(self.script)
        self.assertEqual(result.returncode, 1)
        env = self.repo / ".env"
        self.assertTrue(env.exists())
        self.assertEqual(env.read_text(encoding="utf-8"), (self.repo / ".env.example").read_text(encoding="utf-8"))
        self.assertEqual(env.stat().st_mode & 0o777, 0o600)
        self.assertIn("NEO4J_PASSWORD", result.stderr)
        self.assertEqual([call for call in self.calls() if "up" in call.split()], [])  # nothing was started

    def test_the_placeholder_short_and_empty_passwords_are_refused(self):
        for password in ("change-me", "short", "", "1234567"):
            with self.subTest(password=password):
                self.env_file(f"ELASTIC_HOST=https://es\nNEO4J_PASSWORD={password}\n")
                self.assertEqual(self.run_script(self.script).returncode, 1)
        self.env_file("ELASTIC_HOST=https://es\n")  # no password at all
        self.assertEqual(self.run_script(self.script).returncode, 1)
        self.assertEqual([call for call in self.calls() if "up" in call.split()], [])

    def test_a_good_password_starts_neo4j_and_waits_for_it(self):
        self.env_file("NEO4J_PASSWORD=a-good-password\n")
        result = self.run_script(self.script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls()[-1], "compose up -d --wait neo4j")
        self.assertIn("scripts/setup_neo4j.sh", result.stdout)

    def test_quotes_around_the_password_are_not_part_of_it(self):
        for line in ('NEO4J_PASSWORD="abcdefgh1"', "NEO4J_PASSWORD='abcdefgh1'"):
            with self.subTest(line=line):
                self.env_file(line + "\n")
                self.assertEqual(self.run_script(self.script).returncode, 0)
        # Too short, or the placeholder, once the quotes are taken off - although with them the value would pass.
        started = [call for call in self.calls() if "up" in call.split()]
        for line in ('NEO4J_PASSWORD="1234567"', "NEO4J_PASSWORD='1234567'", 'NEO4J_PASSWORD="change-me"', "NEO4J_PASSWORD='change-me'"):
            with self.subTest(line=line):
                self.env_file(line + "\n")
                self.assertEqual(self.run_script(self.script).returncode, 1)
        self.assertEqual([call for call in self.calls() if "up" in call.split()], started)  # none of them started Neo4j

    def test_the_last_assignment_wins_like_in_the_env_file_itself(self):
        self.env_file("NEO4J_PASSWORD=change-me\nNEO4J_PASSWORD=a-good-password\n")
        self.assertEqual(self.run_script(self.script).returncode, 0)

    def test_a_password_with_shell_characters_is_never_executed(self):
        marker = self.tmp / "executed"
        for value, exit_code in (
            (f"`touch {marker}`-and-more", 0),
            (f"'$(touch {marker})-and-more'", 0),  # single quotes: taken literally
            (f"$(touch {marker})-and-more", 1),  # refused for its "$", and still never run
        ):
            with self.subTest(value=value):
                self.env_file(f"NEO4J_PASSWORD={value}\n")
                self.assertEqual(self.run_script(self.script).returncode, exit_code)
                self.assertFalse(marker.exists())

    def test_a_dollar_sign_is_only_accepted_inside_single_quotes(self):
        # Docker Compose expands "$" in an unquoted or double-quoted value and the tool does not: the two would
        # disagree about the password, and Neo4j would be started with one the tool cannot log in with
        for line in ("NEO4J_PASSWORD=abc$defgh1", 'NEO4J_PASSWORD="abc$defgh1"', "NEO4J_PASSWORD=abcdefgh1$", "NEO4J_PASSWORD=${HOME}abcdefgh"):
            with self.subTest(line=line):
                self.env_file(line + "\n")
                result = self.run_script(self.script)
                self.assertEqual(result.returncode, 1)
                self.assertIn("single quotes", result.stderr)
                self.assertIn("NEO4J_PASSWORD='...'", result.stderr)  # and says how to write it
        self.env_file("NEO4J_PASSWORD='ab'$'cdefgh1'\n")  # the quote in the middle ends the literal: not one quoted value
        self.assertEqual(self.run_script(self.script).returncode, 1)
        self.assertEqual([call for call in self.calls() if "up" in call.split()], [])  # Neo4j was never started
        for line in ("NEO4J_PASSWORD='abc$defgh1'", "NEO4J_PASSWORD='${HOME}abcdefgh'", "NEO4J_PASSWORD='$$$$$$$$'"):
            with self.subTest(line=line):
                self.env_file(line + "\n")
                result = self.run_script(self.script)
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len([call for call in self.calls() if "up" in call.split()]), 3)

    def test_a_password_without_a_dollar_sign_needs_no_quotes(self):
        for line in ("NEO4J_PASSWORD=abc-def_ghi.1", 'NEO4J_PASSWORD="abc-def_ghi.1"'):
            with self.subTest(line=line):
                self.env_file(line + "\n")
                self.assertEqual(self.run_script(self.script).returncode, 0)

    def test_an_existing_env_file_is_never_overwritten(self):
        self.env_file("NEO4J_PASSWORD=a-good-password\n# mine\n")
        self.run_script(self.script)
        self.assertIn("# mine", (self.repo / ".env").read_text(encoding="utf-8"))

    def test_the_dashboard_is_optional(self):
        self.env_file("NEO4J_PASSWORD=a-good-password\n")
        self.assertEqual(self.run_script(self.script, "--with-dashboard").returncode, 0)
        self.assertEqual(self.calls()[-1], "compose --profile dashboard up -d --wait")

    def test_an_unknown_option_is_refused_and_help_is_shown(self):
        self.assertEqual(self.run_script(self.script, "--nonsense").returncode, 2)
        result = self.run_script(self.script, "--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("--with-dashboard", result.stdout)
        self.assertEqual(self.calls(), [])

    def test_without_docker_it_stops_before_touching_anything(self):
        (self.bin / "docker").unlink()
        result = self.run_script(self.script)
        self.assertEqual(result.returncode, 2)
        self.assertIn("docker is not installed", result.stderr)  # and not the message about Compose
        self.assertFalse((self.repo / ".env").exists())

    def test_docker_without_compose_v2_is_refused(self):
        (self.fake / "no-compose").touch()
        result = self.run_script(self.script)
        self.assertEqual(result.returncode, 2)
        self.assertIn("Compose", result.stderr)


class ComposeFile(unittest.TestCase):
    """What docker-compose.yml must keep, read as text (no Docker needed)."""

    @classmethod
    def setUpClass(cls):
        path = ROOT / "docker-compose.yml"
        if not path.is_file():
            raise unittest.SkipTest("no docker-compose.yml: not running from a source tree")
        cls.text = path.read_text(encoding="utf-8")
        cls.lines = [line.split("#", 1)[0].rstrip() for line in cls.text.splitlines()]

    def test_the_password_is_required_and_only_neo4j_auth_carries_it(self):
        code = "\n".join(self.lines)
        self.assertIn("NEO4J_AUTH: neo4j/${NEO4J_PASSWORD:?", code)
        self.assertNotIn("NEO4J_PASSWORD:", code.replace("NEO4J_PASSWORD:?", ""))  # never a container variable of its own
        self.assertNotIn("env_file", code)  # the whole .env must not become Neo4j settings

    def test_every_published_port_is_bound_to_this_machine_only(self):
        published = [line.strip() for line in self.lines if line.strip().startswith("- \"") and ":" in line]
        self.assertEqual(len(published), 3)
        for line in published:
            self.assertTrue(line.startswith('- "127.0.0.1:'), line)

    def test_the_dashboard_is_behind_a_profile(self):
        code = "\n".join(self.lines)
        self.assertIn('profiles: ["dashboard"]', code)

    def test_the_documented_ports_match_the_defaults_of_the_settings(self):
        env_example = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("NEO4J_URI=bolt://localhost:7687", env_example)
        self.assertIn('"127.0.0.1:7687:7687"', self.text)
        self.assertIn("NEODASH_URL=http://localhost:5005", env_example)
        self.assertIn('"127.0.0.1:5005:5005"', self.text)


if __name__ == "__main__":
    unittest.main()
