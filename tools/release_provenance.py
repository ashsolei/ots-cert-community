"""Checksums, provenance and anonymous verification for a public prerelease.

Run as ``python -m tools.release_provenance`` from the repository root.

A release directory is flat, exactly as GitHub lists the assets: the bundle
files written by ``tools/release_bundle.py`` (``manifest.json``, the source
distribution and the wheel) plus ``SHA256SUMS``, ``release-provenance.json``
and ``attestation.sigstore.json``.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

from tools import release_bundle as bundle
from tools.release_guard import PUBLIC_COMMUNITY_REPOSITORY, PUBLIC_COMMUNITY_URL, TAG, WORKFLOW_FILE


CHECKSUMS = "SHA256SUMS"
PROVENANCE = "release-provenance.json"
ATTESTATION = "attestation.sigstore.json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
BUILD_TYPE = f"{PUBLIC_COMMUNITY_URL}/release/experimental-bundle/v1"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
RUN_ID = re.compile(r"[1-9][0-9]{0,18}")
TEXT_LIMIT = 64 * 1024
ATTESTATION_LIMIT = 1024 * 1024
# The attestation is checked as an anonymous user: no token reaches cosign.
COSIGN_ENV = (
    "PATH", "HOME", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "LANG", "LC_ALL", "LC_CTYPE",
)


def require(condition, message):
    if not condition:
        raise bundle.BundleError(message)


def tag_of(ref):
    tag = ref.removeprefix("refs/tags/")
    require(tag != ref and TAG.fullmatch(tag) is not None, "provenance ref is not a semver tag")
    return tag


def builder_id(ref):
    """The workflow identity that the signing certificate must carry for this tag."""
    tag_of(ref)
    return f"{PUBLIC_COMMUNITY_URL}/{WORKFLOW_FILE}@{ref}"


def invocation_prefix():
    return f"{PUBLIC_COMMUNITY_URL}/actions/runs/"


def read(path, limit):
    with bundle.open_regular(path) as handle:
        contents = handle.read(limit + 1)
    require(0 < len(contents) <= limit, f"{path.name} is empty or too large")
    return contents


def file_sha256(path):
    return bundle.measure(path)["sha256"]


def artifact_names(manifest):
    return [manifest["artifacts"][kind]["filename"] for kind in ("sdist", "wheel")]


def check_tag(manifest, tag):
    """The tag must name the package version in the manifest, e.g. v0.1.0 for 0.1.0."""
    version = bundle.SDIST.fullmatch(manifest["artifacts"]["sdist"]["filename"]).group(1)
    require(tag == f"v{version}", f"tag {tag} does not match package version {version}")


def load_manifest(release_dir):
    require(release_dir.is_dir() and not release_dir.is_symlink(), "release directory must be real")
    contents = read(release_dir / bundle.MANIFEST, bundle.MANIFEST_LIMIT)
    manifest = json.loads(contents.decode("utf-8"), object_pairs_hook=bundle.unique_keys)
    bundle.validate_manifest(manifest)
    for entry in manifest["artifacts"].values():
        require(bundle.measure(release_dir / entry["filename"]) == entry,
                f"size or SHA-256 does not match: {entry['filename']}")
    return manifest, hashlib.sha256(contents).hexdigest()


def statement(manifest, manifest_sha256, ref, run_id=""):
    predicate = {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {
                "artifacts": manifest["artifacts"],
                "distribution": manifest["distribution"],
                "ref": ref,
                "repository": PUBLIC_COMMUNITY_REPOSITORY,
                "sourceCommit": manifest["commit"],
                "workflow": WORKFLOW_FILE,
            },
            "internalParameters": {},
            "resolvedDependencies": [{
                "digest": {"gitCommit": manifest["commit"]},
                "uri": f"git+{PUBLIC_COMMUNITY_URL}@{manifest['commit']}",
            }],
        },
        "runDetails": {"builder": {"id": builder_id(ref)}},
    }
    if run_id:
        require(RUN_ID.fullmatch(run_id) is not None, "run id must be a positive integer")
        predicate["runDetails"]["metadata"] = {"invocationId": invocation_prefix() + run_id}
    document = {
        "_type": STATEMENT_TYPE,
        "predicate": predicate,
        "predicateType": PREDICATE_TYPE,
        "subject": [{"digest": {"sha256": manifest_sha256}, "name": bundle.MANIFEST}],
    }
    encoded = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    require(len(encoded) <= TEXT_LIMIT, "provenance is too large")
    return encoded


def write_exclusive(path, data):
    require(not os.path.lexists(path), f"already exists: {path.name}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def prepare(release_dir, ref, run_id=""):
    """Add SHA256SUMS and release-provenance.json to a freshly built bundle directory."""
    manifest, manifest_sha256 = bundle.verify_bundle(release_dir)
    check_tag(manifest, tag_of(ref))
    encoded = statement(manifest, manifest_sha256, ref, run_id)
    write_exclusive(release_dir / PROVENANCE, encoded)
    try:
        entries = {bundle.MANIFEST: manifest_sha256, PROVENANCE: hashlib.sha256(encoded).hexdigest()}
        for kind in ("sdist", "wheel"):
            entries[manifest["artifacts"][kind]["filename"]] = manifest["artifacts"][kind]["sha256"]
        write_exclusive(release_dir / CHECKSUMS,
                        "".join(f"{digest}  {name}\n" for name, digest in sorted(entries.items())).encode())
    except BaseException:
        (release_dir / PROVENANCE).unlink(missing_ok=True)
        raise
    return manifest, manifest_sha256


def parse_checksums(contents):
    require(contents.endswith(b"\n"), "invalid checksum document")
    entries = {}
    for line in contents.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        require(separator == "  " and bundle.SHA256.fullmatch(digest) is not None and
                name != "" and "/" not in name and name not in entries, "invalid checksum line")
        entries[name] = digest
    return entries


def load_provenance(contents, manifest, manifest_sha256):
    """Check the provenance statement against the manifest and return its ref."""
    document = json.loads(contents.decode("utf-8"), object_pairs_hook=bundle.unique_keys)
    require(isinstance(document, dict) and
            set(document) == {"_type", "predicate", "predicateType", "subject"} and
            document["_type"] == STATEMENT_TYPE and document["predicateType"] == PREDICATE_TYPE,
            "invalid provenance statement")
    require(document["subject"] == [{"digest": {"sha256": manifest_sha256}, "name": bundle.MANIFEST}],
            "provenance subject is not the manifest digest")
    predicate = document["predicate"]
    require(isinstance(predicate, dict) and set(predicate) == {"buildDefinition", "runDetails"},
            "invalid provenance predicate")
    definition = predicate["buildDefinition"]
    require(isinstance(definition, dict) and
            set(definition) == {"buildType", "externalParameters", "internalParameters",
                                "resolvedDependencies"} and
            definition["buildType"] == BUILD_TYPE and definition["internalParameters"] == {},
            "invalid provenance build definition")
    parameters = definition["externalParameters"]
    require(isinstance(parameters, dict) and
            set(parameters) == {"artifacts", "distribution", "ref", "repository",
                                "sourceCommit", "workflow"} and
            parameters["repository"] == PUBLIC_COMMUNITY_REPOSITORY and
            parameters["workflow"] == WORKFLOW_FILE and
            parameters["distribution"] == manifest["distribution"] and
            parameters["sourceCommit"] == manifest["commit"] and
            parameters["artifacts"] == manifest["artifacts"],
            "provenance parameters do not match the manifest")
    ref = parameters["ref"]
    require(isinstance(ref, str), "invalid provenance ref")
    details = predicate["runDetails"]
    require(isinstance(details, dict) and set(details) <= {"builder", "metadata"} and
            details.get("builder") == {"id": builder_id(ref)},
            "provenance builder is not the public community workflow")
    if "metadata" in details:
        metadata = details["metadata"]
        invocation = metadata.get("invocationId") if isinstance(metadata, dict) else None
        require(isinstance(metadata, dict) and set(metadata) == {"invocationId"} and
                isinstance(invocation, str) and
                invocation.startswith(invocation_prefix()) and
                RUN_ID.fullmatch(invocation.removeprefix(invocation_prefix())) is not None,
                "provenance invocation is not a run of the public repository")
    require(definition["resolvedDependencies"] == [{
        "digest": {"gitCommit": manifest["commit"]},
        "uri": f"git+{PUBLIC_COMMUNITY_URL}@{manifest['commit']}",
    }], "provenance source does not match the manifest commit")
    check_tag(manifest, tag_of(ref))
    return ref


def verify_files(release_dir):
    """Check hashes and provenance bindings. This does not identify the publisher."""
    manifest, manifest_sha256 = load_manifest(release_dir)
    entries = parse_checksums(read(release_dir / CHECKSUMS, TEXT_LIMIT))
    require(set(entries) == {bundle.MANIFEST, PROVENANCE, *artifact_names(manifest)},
            "checksums do not list the manifest, packages and provenance")
    for name, digest in entries.items():
        require(file_sha256(release_dir / name) == digest, f"checksum does not match: {name}")
    ref = load_provenance(read(release_dir / PROVENANCE, TEXT_LIMIT), manifest, manifest_sha256)
    return manifest, manifest_sha256, ref


def cosign_environment(base):
    env = {key: base[key] for key in COSIGN_ENV if base.get(key)}
    env.setdefault("PATH", os.defpath)
    return env


def cosign_argv(cosign, attestation, blob, ref, commit):
    return [
        cosign, "verify-blob-attestation",
        "--bundle", str(attestation),
        "--certificate-identity", builder_id(ref),
        "--certificate-oidc-issuer", OIDC_ISSUER,
        "--certificate-github-workflow-sha", commit,
        "--type", PREDICATE_TYPE,
        str(blob),
    ]


def verify_publisher(release_dir, tag, env):
    """Verify every checksummed file against the signed attestation of exactly this tag."""
    manifest, manifest_sha256, ref = verify_files(release_dir)
    require(ref == f"refs/tags/{tag}", f"the release was built for {ref}, not tag {tag}")
    check_tag(manifest, tag_of(ref))
    attestation = release_dir / ATTESTATION
    require(attestation.is_file(), f"{ATTESTATION} is missing; it identifies the publisher")
    read(attestation, ATTESTATION_LIMIT)
    clean = cosign_environment(env)
    cosign = shutil.which("cosign", path=clean["PATH"])
    require(cosign is not None, "cosign 3 or later is required to verify the publisher attestation")
    for name in parse_checksums(read(release_dir / CHECKSUMS, TEXT_LIMIT)):
        result = subprocess.run(
            cosign_argv(cosign, attestation, release_dir / name, ref, manifest["commit"]),
            env=clean, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=180,
            check=False,
        )
        require(result.returncode == 0,
                f"publisher attestation rejected {name}: {result.stderr.strip()}")
    return manifest, manifest_sha256, ref


def release_notes(manifest, manifest_sha256, ref):
    tag = tag_of(ref)
    return (
        f"Experimentell förhandsutgåva av ots-cert {tag}.\n\n"
        "Det här är inte ett produktionslöfte eller en bedömning av signaturernas styrka.\n\n"
        f"- Commit: `{manifest['commit']}`\n"
        f"- Manifest SHA-256: `{manifest_sha256}`\n"
        "- `SHA256SUMS` binder filernas hash till varandra men identifierar inte utgivaren.\n"
        "- Utgivaren binds av `attestation.sigstore.json`. Kontrollera den utan GitHub-konto "
        "med `cosign` 3 och källträdet vid samma tagg:\n\n"
        "```sh\n"
        f"python3 -m tools.release_provenance verify ./release --tag {tag}\n"
        "```\n\n"
        f"- Förväntad arbetsflödesidentitet: `{builder_id(ref)}`\n"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m tools.release_provenance", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_command = commands.add_parser("prepare", help="add checksums and provenance to a bundle")
    prepare_command.add_argument("release_dir", type=Path)
    prepare_command.add_argument("--ref", required=True, help="the tag ref, for example refs/tags/v0.1.0")
    prepare_command.add_argument("--run-id", default="")
    verify_command = commands.add_parser("verify", help="verify downloaded release files")
    verify_command.add_argument("release_dir", type=Path)
    mode = verify_command.add_mutually_exclusive_group(required=True)
    mode.add_argument("--tag", help="the release tag, for example v0.1.0; verifies the publisher too")
    mode.add_argument("--hashes-only", action="store_true",
                      help="check hashes and provenance bindings without the publisher")
    notes_command = commands.add_parser("notes", help="print release notes for a verified directory")
    notes_command.add_argument("release_dir", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            manifest, digest = prepare(args.release_dir, args.ref, args.run_id)
            print(f"Manifest SHA-256: {digest}\nCommit: {manifest['commit']}")
        elif args.command == "notes":
            manifest, digest, ref = verify_files(args.release_dir)
            print(release_notes(manifest, digest, ref), end="")
        elif args.hashes_only:
            manifest, digest, _ref = verify_files(args.release_dir)
            print(json.dumps(manifest, indent=2, sort_keys=True))
            print(f"Manifest SHA-256: {digest} (publisher signature was not checked)", file=sys.stderr)
        else:
            manifest, digest, ref = verify_publisher(args.release_dir, args.tag, os.environ)
            print(json.dumps(manifest, indent=2, sort_keys=True))
            print(f"Manifest SHA-256: {digest} (publisher attestation verified for {builder_id(ref)})",
                  file=sys.stderr)
    except (bundle.BundleError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"release verification failed: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("release verification interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
