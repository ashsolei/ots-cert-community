"""Build or verify a local ots-cert release bundle."""

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 can still verify a bundle.
    tomllib = None


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "manifest.json"
MANIFEST_LIMIT = 64 * 1024
DISTRIBUTION = "ots-cert"
CHECKS = ["archived-source-tests", "sdist-source-tests", "installed-wheel"]
COMMIT = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
SHA256 = re.compile(r"[a-f0-9]{64}")
VERSION = r"([0-9][A-Za-z0-9_.!+]*)"
SDIST = re.compile(rf"ots[-_]cert-{VERSION}\.tar\.gz")
WHEEL = re.compile(
    rf"ots_cert-{VERSION}-(?:[0-9][A-Za-z0-9_]*-)?"
    r"[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl"
)


class BundleError(Exception):
    """A release input or check failed."""


def require(condition, message):
    if not condition:
        raise BundleError(message)


def run(command, *, cwd, env, check=True, capture=False):
    return subprocess.run(
        command, cwd=cwd, env=env, check=check, text=True, capture_output=capture,
    )


def extract(archive, target):
    with tarfile.open(archive) as source:
        source.extractall(target, filter="data")


def archive_commit(root, ref, work, env):
    def git(*args):
        return run(
            ["git", "--no-replace-objects", "-C", root, *args],
            cwd=work, env=env, capture=True,
        ).stdout.strip()

    commit = git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}")
    require(COMMIT.fullmatch(commit), "Git did not return a full commit ID")
    object_format = git("rev-parse", "--show-object-format")
    objects = git("rev-parse", "--path-format=absolute", "--git-path", "objects")
    bare = work / "git"
    # Read the checkout's objects without its local config, replacement refs or
    # info/attributes: only attributes from the archived commit should apply.
    run(
        ["git", "init", "--quiet", "--bare", "--template=",
         f"--object-format={object_format}", bare],
        cwd=work, env=env,
    )
    tar = work / "source.tar"
    run(
        ["git", "--no-replace-objects", f"--git-dir={bare}", "archive",
         "--format=tar", f"--output={tar}", commit],
        cwd=work, env={**env, "GIT_OBJECT_DIRECTORY": objects},
    )
    source = work / "source"
    extract(tar, source)
    return commit, source


def clean_environment(work):
    home = work / "home"
    scratch = work / "tmp"
    home.mkdir()
    scratch.mkdir()
    return {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(home),
        "TMPDIR": str(scratch),
        "PIP_CONFIG_FILE": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def pip_sources(no_index, find_links, environ):
    setting = environ.get("PIP_NO_INDEX", "").lower()
    if not no_index:
        require(setting in ("", "n", "no", "f", "false", "off", "0",
                            "y", "yes", "t", "true", "on", "1"),
                "PIP_NO_INDEX must be a boolean")
        no_index = setting in ("y", "yes", "t", "true", "on", "1")
    options = ["--no-index"] if no_index else []
    for location in [*environ.get("PIP_FIND_LINKS", "").split(), *find_links]:
        if "://" in location:
            url = urlsplit(location)
            require(url.scheme == "file" and url.netloc in ("", "localhost")
                    and not url.query and not url.fragment,
                    "--find-links only accepts local wheelhouses or wheel files")
            location = unquote(url.path)
        path = Path(location).resolve()
        require(path.is_dir() or (path.is_file() and path.suffix == ".whl"),
                f"not a local wheelhouse or wheel file: {path}")
        options.extend(["--find-links", str(path)])
    return options


def build_requirements(source):
    config = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
    build = config.get("build-system", {})
    require(isinstance(build, dict) and build.get("build-backend") == "setuptools.build_meta" and
            "backend-path" not in build, "expected the setuptools build backend")
    requirements = build.get("requires")
    # This project has a single build requirement and no runtime dependencies.
    # Keep offline pip from following a direct URL supplied as a requirement.
    require(isinstance(requirements, list) and len(requirements) == 1 and
            isinstance(requirements[0], str) and re.fullmatch(
                r"setuptools(?:\s*(?:===|==|!=|~=|>=|<=|>|<)\s*[A-Za-z0-9.*!+_-]+"
                r"(?:\s*,\s*(?:===|==|!=|~=|>=|<=|>|<)\s*[A-Za-z0-9.*!+_-]+)*)?",
                requirements[0], re.IGNORECASE), "expected a setuptools version requirement")
    return requirements


def check_source_payload(source, unpacked):
    """Compare shipped source trees, ignoring setuptools' top-level metadata."""
    roots = {"otscert", "round4", "tools", "examples", "deploy", "docs", "tests", "distribution"}
    top = {"pyproject.toml", "MANIFEST.in", "LICENSE", ".dockerignore"}

    def inventory(root):
        return {p.relative_to(root) for p in root.rglob("*") if p.is_file()
                and (p.relative_to(root).parts[0] in roots or
                     p.relative_to(root).parts[:2] == (".github", "workflows") or
                     (p.parent == root and (p.name in top or p.suffix == ".md")))}

    expected, actual = inventory(source), inventory(unpacked)
    require(any(p.parts[0] == "tests" for p in expected), "archived tests are missing")
    require(expected == actual,
            f"source distribution differs from archived file list: {sorted(expected ^ actual)}")
    for path in sorted(expected):
        require((source / path).read_bytes() == (unpacked / path).read_bytes(),
                f"source distribution differs from archived contents: {path}")


def build_artifacts(source, output, work, env, sources):
    requirements = build_requirements(source)
    venv = work / "venv"
    run([sys.executable, "-Im", "venv", "--without-pip", venv], cwd=work, env=env)
    python = venv / "bin" / "python"
    if run([python, "-I", "-c", "import ensurepip"], cwd=work, env=env,
           capture=True, check=False).returncode == 0:
        run([python, "-Im", "ensurepip"], cwd=work, env=env)
        pip = [python, "-Im", "pip"]
    else:
        # Some system Python distributions package pip but omit ensurepip.
        pip = [sys.executable, "-Im", "pip", "--python", python]
    pip = [*pip, "--disable-pip-version-check", "--no-cache-dir", "--no-input"]
    run([*pip, "install", "--no-deps", "--only-binary=:all:", *sources, *requirements],
        cwd=work, env=env)

    run([python, "-EsB", "-c",
         "import sys; from setuptools.build_meta import build_sdist; build_sdist(sys.argv[1])",
         output], cwd=source, env=env)
    sdist = only_artifact(output.glob("*.tar.gz"), "source distribution")
    unpacked = work / "sdist"
    extract(sdist, unpacked)
    sdist_source = only_artifact(unpacked.iterdir(), "source distribution root")
    require(sdist_source.is_dir(), "expected a directory inside the source distribution")
    check_source_payload(source, sdist_source)
    run([sys.executable, "-EsBm", "unittest", "discover"], cwd=sdist_source, env=env)

    run([*pip, "wheel", "--no-index", "--no-deps", "--no-build-isolation",
         "--wheel-dir", output, sdist], cwd=work, env=env)
    wheel = only_artifact(output.glob("*.whl"), "wheel")
    run(["sh", sdist_source / "tools" / "check-wheel.sh", wheel], cwd=work, env=env)
    return {"sdist": sdist, "wheel": wheel}


def only_artifact(paths, kind):
    paths = list(paths)
    require(len(paths) == 1, f"expected exactly one {kind}, found {len(paths)}")
    return paths[0]


def open_regular(path):
    # A bundle inspection must not follow symlinks or block on special files.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), f"not a regular file: {path.name}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def measure(path):
    length = 0
    sha256 = hashlib.sha256()
    with open_regular(path) as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            length += len(block)
            sha256.update(block)
    return {"filename": path.name, "bytes": length, "sha256": sha256.hexdigest()}


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate key in manifest JSON")
        result[key] = value
    return result


def validate_manifest(manifest):
    require(isinstance(manifest, dict) and
            set(manifest) == {"schema", "distribution", "commit", "checks", "artifacts"} and
            type(manifest["schema"]) is int and manifest["schema"] == 1,
            "invalid manifest schema")
    require(manifest["distribution"] == DISTRIBUTION and
            isinstance(manifest["commit"], str) and COMMIT.fullmatch(manifest["commit"]) and
            manifest["checks"] == CHECKS, "invalid manifest metadata")
    artifacts = manifest["artifacts"]
    require(isinstance(artifacts, dict) and set(artifacts) == {"sdist", "wheel"},
            "expected one source distribution and one wheel in the manifest")
    versions = []
    for kind, pattern in (("sdist", SDIST), ("wheel", WHEEL)):
        entry = artifacts[kind]
        require(isinstance(entry, dict) and set(entry) == {"filename", "bytes", "sha256"} and
                isinstance(entry["filename"], str) and type(entry["bytes"]) is int and
                entry["bytes"] > 0 and isinstance(entry["sha256"], str) and
                SHA256.fullmatch(entry["sha256"]), f"invalid {kind} metadata")
        name = pattern.fullmatch(entry["filename"])
        require(name is not None, f"invalid {kind} filename")
        versions.append(name.group(1))
    require(versions[0] == versions[1], "the source distribution and wheel versions differ")


def verify_bundle(directory, expected_sha256=None):
    require(directory.is_dir() and not directory.is_symlink(),
            "bundle must be a real directory")
    with open_regular(directory / MANIFEST) as file:
        contents = file.read(MANIFEST_LIMIT + 1)
    require(len(contents) <= MANIFEST_LIMIT, "manifest is too large")
    manifest_sha256 = hashlib.sha256(contents).hexdigest()
    if expected_sha256 is not None:
        expected_sha256 = expected_sha256.lower()
        require(SHA256.fullmatch(expected_sha256), "expected a 64-digit manifest SHA-256")
        require(hmac.compare_digest(manifest_sha256, expected_sha256),
                "trusted manifest SHA-256 does not match")
    manifest = json.loads(contents.decode("utf-8"), object_pairs_hook=unique_keys)
    validate_manifest(manifest)
    artifacts = manifest["artifacts"].values()
    require({path.name for path in directory.iterdir()} ==
            {MANIFEST, *(entry["filename"] for entry in artifacts)},
            "bundle is missing a listed artifact or contains extra files")
    for entry in artifacts:
        require(measure(directory / entry["filename"]) == entry,
                f"size or SHA-256 does not match: {entry['filename']}")
    return manifest, manifest_sha256


def publish(staged, destination):
    # mkdir reserves a new target without clobbering even an empty directory.
    # An interruption before the last move leaves no manifest to verify.
    destination.mkdir(mode=0o700)
    try:
        for path in sorted(staged.iterdir(), key=lambda p: p.name == MANIFEST):
            path.rename(destination / path.name)
    except BaseException:
        shutil.rmtree(destination)
        raise


def build_bundle(root, destination, ref, sources):
    require(tomllib is not None and hasattr(tarfile, "data_filter"),
            "build requires Python 3.11+ with tar extraction filters (Python 3.12 recommended)")
    require(not os.path.lexists(destination), f"destination already exists: {destination}")
    destination = destination.parent.resolve(strict=True) / destination.name
    with tempfile.TemporaryDirectory(prefix=".ots-release-", dir=destination.parent) as temp:
        work = Path(temp)
        env = clean_environment(work)
        commit, source = archive_commit(root, ref, work, env)
        print(f"Checking committed source {commit}", file=sys.stderr, flush=True)
        source_tests = work / "source-tests"
        shutil.copytree(source, source_tests, symlinks=True)
        run([sys.executable, "-EsBm", "unittest", "discover"], cwd=source_tests, env=env)
        staged = work / "bundle"
        staged.mkdir()
        artifacts = build_artifacts(source, staged, work, env, sources)
        manifest = {
            "schema": 1,
            "distribution": DISTRIBUTION,
            "commit": commit,
            "checks": CHECKS,
            "artifacts": {kind: measure(path) for kind, path in artifacts.items()},
        }
        (staged / MANIFEST).write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8",
        )
        _, digest = verify_bundle(staged)
        publish(staged, destination)
    return digest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="build and test artifacts from a committed tree")
    build.add_argument("destination", type=Path, help="new directory in an existing parent")
    build.add_argument("--ref", default="HEAD", help="Git ref or commit (default: HEAD)")
    build.add_argument("--no-index", action="store_true", help="disable the package index")
    build.add_argument("--find-links", action="append", default=[], metavar="PATH",
                       help="local wheelhouse or wheel file (repeatable)")
    verify = commands.add_parser("verify", help="verify and print the manifest without running code")
    verify.add_argument("bundle", type=Path)
    verify.add_argument("--manifest-sha256", metavar="HEX", help="trusted digest from elsewhere")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            sources = pip_sources(args.no_index, args.find_links, os.environ)
            digest = build_bundle(ROOT, args.destination, args.ref, sources)
            print(f"Bundle ready: {args.destination}\nManifest SHA-256: {digest}")
        else:
            manifest, digest = verify_bundle(args.bundle, args.manifest_sha256)
            print(json.dumps(manifest, indent=2, sort_keys=True))
            trust = ("trusted manifest digest matched" if args.manifest_sha256 is not None
                     else "no trusted manifest digest supplied")
            print(f"Manifest SHA-256: {digest} ({trust})", file=sys.stderr)
    except subprocess.CalledProcessError as error:
        detail = f": {error.stderr.strip()}" if error.stderr else ""
        print(f"release bundle failed: {error.cmd[0]} exited {error.returncode}{detail}",
              file=sys.stderr)
        return 1
    except (BundleError, OSError, ValueError, RecursionError, tarfile.TarError) as error:
        print(f"release bundle failed: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("release bundle interrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
