import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import release_bundle as bundle
from tools import release_provenance as provenance
from tools.release_guard import PUBLIC_COMMUNITY_REPOSITORY, WORKFLOW_FILE


ROOT = Path(__file__).resolve().parents[1]
COMMIT = "a" * 40
REF = "refs/tags/v0.1.0"
SDIST = "ots_cert-0.1.0.tar.gz"
WHEEL = "ots_cert-0.1.0-py3-none-any.whl"


def write_bundle(directory):
    directory.mkdir()
    artifacts = {}
    for kind, name in (("sdist", SDIST), ("wheel", WHEEL)):
        (directory / name).write_bytes(kind.encode())
        artifacts[kind] = bundle.measure(directory / name)
    manifest = {
        "schema": 1,
        "distribution": "ots-cert",
        "commit": COMMIT,
        "checks": ["archived-source-tests", "sdist-source-tests", "installed-wheel"],
        "artifacts": artifacts,
    }
    (directory / bundle.MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                                             encoding="utf-8")


class ReleaseMetadataTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.release = self.root / "release"
        write_bundle(self.release)

    def test_prepare_writes_flat_checksums_that_sha256sum_accepts(self):
        manifest, digest = provenance.prepare(self.release, REF, "47647838076")
        self.assertEqual(manifest["commit"], COMMIT)
        self.assertEqual(provenance.verify_files(self.release), (manifest, digest, REF))
        self.assertNotIn("/", (self.release / provenance.CHECKSUMS).read_text(encoding="utf-8"))
        if shutil.which("sha256sum"):
            subprocess.run(["sha256sum", "-c", provenance.CHECKSUMS], cwd=self.release, check=True,
                           capture_output=True, timeout=10)
        document = (self.release / provenance.PROVENANCE).read_text(encoding="utf-8")
        self.assertIn(f"github.com/{PUBLIC_COMMUNITY_REPOSITORY}/", document)
        notes = provenance.release_notes(manifest, digest, REF)
        self.assertIn(digest, notes)
        self.assertIn("v0.1.0", notes)
        self.assertIn(provenance.builder_id(REF), notes)

    def test_tag_must_be_a_semver_tag_that_names_the_package_version(self):
        for ref in ("refs/heads/main", "refs/tags/v0.1", "refs/tags/v0.1.0-rc1", "v0.1.0",
                    "refs/tags/v0.1.1", "refs/tags/v0.2.0"):
            with self.subTest(ref=ref):
                with self.assertRaisesRegex(bundle.BundleError, "semver|does not match package version"):
                    provenance.prepare(self.release, ref)
                self.assertEqual({p.name for p in self.release.iterdir()},
                                 {bundle.MANIFEST, SDIST, WHEEL})

    def test_prepare_does_not_overwrite_existing_metadata(self):
        provenance.prepare(self.release, REF)
        before = (self.release / provenance.CHECKSUMS).read_bytes()
        with self.assertRaisesRegex(bundle.BundleError, "extra|already exists"):
            provenance.prepare(self.release, REF)
        self.assertEqual((self.release / provenance.CHECKSUMS).read_bytes(), before)

    def test_tampering_with_any_checksummed_file_is_detected(self):
        provenance.prepare(self.release, REF)
        for name in (WHEEL, SDIST, bundle.MANIFEST, provenance.PROVENANCE):
            with self.subTest(name=name):
                path = self.release / name
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaises(bundle.BundleError):
                    provenance.verify_files(self.release)
                path.write_bytes(original)
        provenance.verify_files(self.release)

    def test_provenance_must_name_the_public_workflow_and_the_manifest(self):
        manifest, digest = provenance.prepare(self.release, REF, "47647838076")
        path = self.release / provenance.PROVENANCE
        original = json.loads(path.read_text(encoding="utf-8"))

        def edit(change):
            document = json.loads(json.dumps(original))
            change(document)
            return (json.dumps(document) + "\n").encode()

        cases = {
            "builder": lambda d: d["predicate"]["runDetails"]["builder"].update(
                id=provenance.builder_id(REF).replace(PUBLIC_COMMUNITY_REPOSITORY, "other/repo")),
            "branch": lambda d: d["predicate"]["runDetails"]["builder"].update(
                id=provenance.builder_id(REF).replace(REF, "refs/heads/main")),
            "commit": lambda d: d["predicate"]["buildDefinition"]["externalParameters"].update(
                sourceCommit="b" * 40),
            "subject": lambda d: d["subject"][0]["digest"].update(sha256="0" * 64),
            "run": lambda d: d["predicate"]["runDetails"]["metadata"].update(
                invocationId="runs/1"),
            "extra": lambda d: d.update(extra=1),
        }
        for label, change in cases.items():
            with self.subTest(label):
                with self.assertRaises(bundle.BundleError):
                    provenance.load_provenance(edit(change), manifest, digest)
        provenance.load_provenance(path.read_bytes(), manifest, digest)

    def test_checksums_must_list_exactly_the_release_files(self):
        provenance.prepare(self.release, REF)
        path = self.release / provenance.CHECKSUMS
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        for label, text in (("missing", "".join(lines[1:])), ("nested", lines[0].replace("  ", "  bundle/", 1)
                                                              + "".join(lines[1:])),
                            ("repeated", "".join(lines) + lines[0]), ("garbage", "not a checksum\n")):
            with self.subTest(label):
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(bundle.BundleError):
                    provenance.verify_files(self.release)

    def test_extra_files_do_not_prevent_verification(self):
        provenance.prepare(self.release, REF)
        (self.release / "notes.txt").write_text("downloaded next to it", encoding="utf-8")
        provenance.verify_files(self.release)

    def test_cosign_checks_the_exact_tag_identity_issuer_and_commit(self):
        argv = provenance.cosign_argv("cosign", Path("attestation.sigstore.json"),
                                      Path("manifest.json"), REF, COMMIT)
        identity = argv[argv.index("--certificate-identity") + 1]
        self.assertEqual(identity, provenance.builder_id(REF))
        self.assertTrue(identity.endswith(f"/{PUBLIC_COMMUNITY_REPOSITORY}/{WORKFLOW_FILE}@{REF}"))
        self.assertEqual(argv[argv.index("--certificate-oidc-issuer") + 1], provenance.OIDC_ISSUER)
        self.assertEqual(argv[argv.index("--certificate-github-workflow-sha") + 1], COMMIT)
        self.assertEqual(argv[argv.index("--type") + 1], provenance.PREDICATE_TYPE)
        self.assertEqual(argv[1], "verify-blob-attestation")
        for flag in ("--certificate-identity-regexp", "--insecure-ignore-sct", "--insecure-ignore-tlog",
                     "--trusted-root", "--key"):
            self.assertNotIn(flag, argv)

    def fake_cosign(self, exit_status=0):
        fake = self.root / "bin"
        fake.mkdir()
        log = self.root / "cosign.log"
        script = fake / "cosign"
        script.write_text(f'#!/bin/sh\nprintf "%s|%s\\n" "${{GH_TOKEN-unset}}" "$*" >> "{log}"\n'
                          f"exit {exit_status}\n", encoding="utf-8")
        script.chmod(0o755)
        return {"PATH": f"{fake}{os.pathsep}{os.defpath}", "GH_TOKEN": "secret",
                "GITHUB_TOKEN": "secret", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "secret"}, log

    @unittest.skipUnless(os.path.exists("/bin/sh"), "requires a POSIX shell")
    def test_publisher_check_runs_anonymously_for_every_file_of_this_tag(self):
        provenance.prepare(self.release, REF)
        (self.release / provenance.ATTESTATION).write_text("{}", encoding="utf-8")
        env, log = self.fake_cosign()
        provenance.verify_publisher(self.release, "v0.1.0", env)
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(calls), 4)
        self.assertTrue(all(call.startswith("unset|verify-blob-attestation ") for call in calls))
        self.assertEqual({call.rsplit("/", 1)[1] for call in calls},
                         {bundle.MANIFEST, SDIST, WHEEL, provenance.PROVENANCE})
        with self.assertRaisesRegex(bundle.BundleError, "not tag v0.1.1"):
            provenance.verify_publisher(self.release, "v0.1.1", env)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "requires a POSIX shell")
    def test_publisher_check_fails_closed(self):
        provenance.prepare(self.release, REF)
        env, _log = self.fake_cosign(exit_status=1)
        with self.assertRaisesRegex(bundle.BundleError, "attestation"):
            provenance.verify_publisher(self.release, "v0.1.0", env)
        (self.release / provenance.ATTESTATION).write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(bundle.BundleError, "rejected"):
            provenance.verify_publisher(self.release, "v0.1.0", env)
        with self.assertRaisesRegex(bundle.BundleError, "cosign"):
            provenance.verify_publisher(self.release, "v0.1.0", {"PATH": str(self.root / "empty")})

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-m", "tools.release_provenance", *map(str, args)],
            cwd=ROOT, env={"PATH": os.defpath}, capture_output=True, text=True, timeout=30,
        )

    def test_command_line_needs_a_tag_or_an_explicit_hashes_only_request(self):
        provenance.prepare(self.release, REF)
        checked = self.run_cli("verify", self.release, "--hashes-only")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertIn("publisher signature was not checked", checked.stderr)
        self.assertEqual(json.loads(checked.stdout)["commit"], COMMIT)
        self.assertEqual(self.run_cli("verify", self.release).returncode, 2)
        missing = self.run_cli("verify", self.release, "--tag", "v0.1.0")
        self.assertEqual(missing.returncode, 1)
        self.assertIn("release verification failed", missing.stderr)
        notes = self.run_cli("notes", self.release)
        self.assertEqual(notes.returncode, 0, notes.stderr)
        self.assertIn("--tag v0.1.0", notes.stdout)


if __name__ == "__main__":
    unittest.main()
