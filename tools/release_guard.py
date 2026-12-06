"""Decide whether a GitHub Actions job may publish the experimental prerelease.

Run as ``python -m tools.release_guard`` from the repository root. Only the
designated public repository, a manual dispatch and an existing semver tag pass;
every other value is refused.
"""

import os
import re


PUBLIC_COMMUNITY_REPOSITORY = "ashsolei/ots-cert-community"
PUBLIC_COMMUNITY_URL = "https://github.com/ashsolei/ots-cert-community"
WORKFLOW_FILE = ".github/workflows/community-prerelease.yml"
TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def decide(repository, private, event_name, ref, tag):
    """Return ``(allowed, reason)`` for a release dispatched from ``ref``."""
    if not all(isinstance(value, str) for value in (repository, event_name, ref, tag)):
        return False, "release inputs are incomplete"
    if repository != PUBLIC_COMMUNITY_REPOSITORY:
        return False, "repository is not the designated public community repository"
    if private is not False and private != "false":
        return False, "repository is private or its privacy is unknown"
    if event_name != "workflow_dispatch":
        return False, "only a manual dispatch can publish"
    if TAG.fullmatch(tag) is None or ref != f"refs/tags/{tag}":
        return False, "the dispatch ref is not the requested existing semver tag"
    return True, "publication allowed for the designated public repository"


def main():
    env = os.environ
    allowed, reason = decide(
        env.get("GITHUB_REPOSITORY", ""),
        env.get("OTS_REPOSITORY_PRIVATE", ""),
        env.get("GITHUB_EVENT_NAME", ""),
        env.get("GITHUB_REF", ""),
        env.get("OTS_TAG", ""),
    )
    print(reason)
    return 0 if allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
