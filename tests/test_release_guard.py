import os
import subprocess
import sys
import unittest
from pathlib import Path

from tools import release_guard as guard


ROOT = Path(__file__).resolve().parents[1]
PUBLIC = {
    "repository": guard.PUBLIC_COMMUNITY_REPOSITORY,
    "private": "false",
    "event_name": "workflow_dispatch",
    "ref": "refs/tags/v0.1.0",
    "tag": "v0.1.0",
}
ENVIRONMENT = {
    "GITHUB_REPOSITORY": guard.PUBLIC_COMMUNITY_REPOSITORY,
    "OTS_REPOSITORY_PRIVATE": "false",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REF": "refs/tags/v0.1.0",
    "OTS_TAG": "v0.1.0",
}


class PublicationPolicyTest(unittest.TestCase):
    def decide(self, **changes):
        values = {**PUBLIC, **changes}
        return guard.decide(values["repository"], values["private"], values["event_name"],
                            values["ref"], values["tag"])

    def test_only_a_manual_dispatch_from_the_requested_public_tag_publishes(self):
        for private in ("false", False):
            with self.subTest(private=private):
                allowed, reason = self.decide(private=private)
                self.assertTrue(allowed)
                self.assertIn("designated public", reason)
        for tag in ("v0.1.0", "v1.20.3", "v10.0.0"):
            with self.subTest(tag=tag):
                self.assertTrue(self.decide(tag=tag, ref=f"refs/tags/{tag}")[0])

    def test_repository_name_and_url_agree(self):
        self.assertTrue(guard.PUBLIC_COMMUNITY_URL.endswith("/" + guard.PUBLIC_COMMUNITY_REPOSITORY))

    def test_the_designated_repository_is_the_only_allowed_name(self):
        for repository in ("ashsolei/other", "other/ots-cert-community", "ashsolei/ots-cert",
                           "ashsolei/ots-cert-community-evil", "ashsolei/ots-cert-community/x", ""):
            with self.subTest(repository=repository):
                allowed, reason = self.decide(repository=repository)
                self.assertFalse(allowed)
                self.assertIn("designated public", reason)

    def test_refuses_other_events_privacy_values_and_refs(self):
        cases = (
            {"event_name": "push"},
            {"event_name": "workflow_run"},
            {"event_name": "release"},
            {"private": "true"},
            {"private": True},
            {"private": ""},
            {"private": "False"},
            {"private": None},
            {"tag": "v0.1"},
            {"tag": "0.1.0", "ref": "refs/tags/0.1.0"},
            {"tag": "v0.1.0-rc1", "ref": "refs/tags/v0.1.0-rc1"},
            {"tag": "v01.1.0", "ref": "refs/tags/v01.1.0"},
            {"tag": "v0.1.0 ", "ref": "refs/tags/v0.1.0 "},
            {"tag": "v0.1.0\n", "ref": "refs/tags/v0.1.0\n"},
            {"ref": "refs/heads/v0.1.0"},
            {"ref": "refs/tags/v0.1.1"},
            {"tag": "v0.1.1"},
            {"repository": None},
        )
        for changes in cases:
            with self.subTest(changes=changes):
                self.assertFalse(self.decide(**changes)[0])

    def run_cli(self, environment):
        return subprocess.run(
            [sys.executable, "-m", "tools.release_guard"],
            cwd=ROOT, env={"PATH": os.defpath, **environment}, capture_output=True, text=True, timeout=30,
        )

    def test_command_line_allows_the_public_tag_and_ignores_tokens(self):
        result = self.run_cli({**ENVIRONMENT, "GH_TOKEN": "secret", "GITHUB_TOKEN": "secret"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("secret", result.stdout + result.stderr)

    def test_command_line_fails_closed_when_the_environment_is_incomplete_or_wrong(self):
        self.assertEqual(self.run_cli({}).returncode, 1)
        for name, value in (("GITHUB_REPOSITORY", "ashsolei/other"), ("GITHUB_EVENT_NAME", "push"),
                            ("OTS_TAG", "v9.9.9"), ("OTS_REPOSITORY_PRIVATE", "true")):
            with self.subTest(name=name):
                result = self.run_cli({**ENVIRONMENT, name: value, "GH_TOKEN": "secret"})
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("secret", result.stdout + result.stderr)
        for name in ENVIRONMENT:
            with self.subTest(missing=name):
                partial = {key: value for key, value in ENVIRONMENT.items() if key != name}
                self.assertEqual(self.run_cli(partial).returncode, 1)


if __name__ == "__main__":
    unittest.main()
