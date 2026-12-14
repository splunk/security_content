#!/usr/bin/env python3
"""Update the MITRE ATT&CK and MITRE ATLAS versions pinned in build.yml.

build.yml pins the versions of the external MITRE datasets that detections'
frameworks.mitre IDs are validated against (frameworks.mitre.attack.version and
frameworks.mitre.atlas.version). This script looks up the latest stable release
of each dataset on GitHub. If it is newer than the pinned version, and the
dataset file that contentctl-ng downloads exists for it, the version in
build.yml is updated, together with the example tag and URL in the comments next
to it. A pin is only ever moved forward.

It is run by .github/workflows/update_mitre_framework_versions.yml, which opens
a pull request with the result. Needs: requests, PyYAML.

When run in GitHub Actions it writes "changed" and "pr_title" to $GITHUB_OUTPUT.
Set GITHUB_TOKEN to avoid GitHub's low rate limit for unauthenticated API calls.
"""

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import requests
import yaml

TIMEOUT_SECONDS = 30


class UpdateError(Exception):
    """A problem that should fail the job rather than be skipped."""


@dataclass(frozen=True)
class Framework:
    key: str  # the key under frameworks.mitre in build.yml
    label: str
    repo: str  # the GitHub repository that publishes the releases
    # The release tags that are versions of this dataset. Group 1 is the version
    # as it is written in build.yml.
    tag_re: re.Pattern[str]
    # The file contentctl-ng downloads. {} is the version.
    dataset_url: str


FRAMEWORKS = (
    Framework(
        key="attack",
        label="MITRE ATT&CK",
        repo="mitre/cti",
        tag_re=re.compile(r"^ATT&CK-v(\d+\.\d+)$"),
        dataset_url="https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v{}"
        "/enterprise-attack/enterprise-attack.json",
    ),
    Framework(
        key="atlas",
        label="MITRE ATLAS",
        repo="mitre-atlas/atlas-data",
        tag_re=re.compile(r"^(v\d+\.\d+(?:\.\d+)?)$"),
        dataset_url="https://raw.githubusercontent.com/mitre-atlas/atlas-data/{}"
        "/dist/ATLAS.yaml",
    ),
)


def version_key(version: str) -> tuple[int, ...]:
    """'20.1' -> (20, 1) and 'v2026.11' -> (2026, 11), so versions compare numerically."""
    return tuple(int(n) for n in re.findall(r"\d+", version))


def pinned_versions(build_yml: str) -> dict[str, str]:
    """The versions in build.yml, by framework key."""
    try:
        mitre = yaml.safe_load(build_yml)["frameworks"]["mitre"]
        versions = {fw.key: mitre[fw.key]["version"] for fw in FRAMEWORKS}
    except (KeyError, TypeError) as e:
        raise UpdateError(
            f"build.yml must set frameworks.mitre.<attack|atlas>.version ({e!r})"
        ) from e
    for key, version in versions.items():
        # An unquoted 20.10 would be read as the number 20.1
        if not isinstance(version, str) or not version_key(version):
            raise UpdateError(
                f"frameworks.mitre.{key}.version must be a quoted version, got {version!r}"
            )
    return versions


def latest_release(fw: Framework, token: str | None) -> tuple[str, str]:
    """The (version, release page URL) of the highest stable release of a dataset.

    The highest version is used, not the most recently published release,
    because upstream does not always publish in version order.
    """
    response = requests.get(
        f"https://api.github.com/repos/{fw.repo}/releases",
        params={"per_page": 100},
        headers={"Authorization": f"Bearer {token}"} if token else {},
        timeout=TIMEOUT_SECONDS,
    )
    response.raise_for_status()
    releases = {}
    for release in response.json():
        # Other tags in the repo (such as CAPEC in mitre/cti) do not match tag_re
        match = fw.tag_re.match(release["tag_name"])
        if match and not release["draft"] and not release["prerelease"]:
            releases[match.group(1)] = release["html_url"]
    if not releases:
        raise UpdateError(f"No stable {fw.label} release found in {fw.repo}")
    latest = max(releases, key=version_key)
    return latest, releases[latest]


def dataset_exists(fw: Framework, version: str) -> bool:
    response = requests.head(
        fw.dataset_url.format(version), allow_redirects=True, timeout=TIMEOUT_SECONDS
    )
    if response.status_code == 404:
        return False
    response.raise_for_status()
    return True


def set_version(build_yml: str, fw: Framework, old: str, new: str) -> str:
    """Replace the old version with the new one in the frameworks.mitre.<key> block.

    The block holds the version and the comments that show an example tag and
    URL, so replacing the version everywhere in it updates all of them. Quoting
    and trailing comments are left as they are.
    """
    # The "<key>:" line and the lines indented deeper than it
    block = re.search(
        rf"^( +){fw.key}:[^\n]*\n(?:\1 [^\n]*\n|[ \t]*\n)*", build_yml, re.MULTILINE
    )
    if block is None:
        raise UpdateError(f"Could not find '{fw.key}:' in build.yml")
    # Not part of a longer number, such as 20.1 in 120.1 or 20.10
    old_version = rf"(?<![\d.]){re.escape(old)}(?!\.?\d)"
    updated = re.sub(old_version, new, block.group())
    return build_yml[: block.start()] + updated + build_yml[block.end() :]


def pr_body(changes: list[tuple[Framework, str, str, str]]) -> str:
    rows = "\n".join(
        f"| {fw.label} | `{old}` | [`{new}`]({url}) |" for fw, old, new, url in changes
    )
    return (
        "This PR was opened automatically by the `update_mitre_framework_versions` "
        "workflow. A newer stable release of at least one MITRE dataset is available.\n\n"
        "| Framework | Pinned in `build.yml` | Latest release |\n"
        "|---|---|---|\n"
        f"{rows}\n\n"
        "## What changed\n\n"
        "- `build.yml`: the `frameworks.mitre.<framework>.version` value, and the "
        "example release tag/URL in the comment next to it.\n"
        "- `schemas/`: regenerated by `contentctl-ng build`. The allowed "
        "`frameworks.mitre` IDs in the detection schema follow the pinned versions.\n\n"
        "## Before merging\n\n"
        "- Check that the build result below is passing. A failure usually means "
        "that a technique ID used by a detection was removed or revoked in the new "
        "release. Those detections need their `frameworks.mitre` IDs updated.\n"
        "- Check that the `build`, `appinspect` and `test` checks on this PR pass.\n"
        "- A newer release replaces this PR: the workflow keeps updating this same "
        "branch until it is merged or closed.\n"
    )


def write_github_output(**values: str) -> None:
    if path := os.environ.get("GITHUB_OUTPUT"):
        with open(path, "a", encoding="utf-8") as f:
            f.writelines(f"{key}={value}\n" for key, value in values.items())


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Update the MITRE versions in build.yml"
    )
    parser.add_argument("--build-yml", type=Path, default=Path("build.yml"))
    parser.add_argument(
        "--pr-body-file",
        type=Path,
        help="Write the pull request description to this file if there is a change",
    )
    parser.add_argument(
        "--check-only", action="store_true", help="Do not modify build.yml"
    )
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN")
    build_yml = args.build_yml.read_text(encoding="utf-8")
    pinned = pinned_versions(build_yml)

    changes = []  # (framework, old version, new version, release page URL)
    for fw in FRAMEWORKS:
        old = pinned[fw.key]
        new, release_url = latest_release(fw, token)
        print(f"{fw.label}: pinned {old}, latest release {new}")
        if version_key(new) <= version_key(old):
            print(f"  {fw.label} is up to date")
        elif not dataset_exists(fw, new):
            print(
                f"::warning::{fw.label} {new} is released, but "
                f"{fw.dataset_url.format(new)} does not exist. Not updating."
            )
        else:
            print(f"  {fw.label} will be updated: {old} -> {new}")
            changes.append((fw, old, new, release_url))

    if not changes:
        write_github_output(changed="false")
        return 0

    updated = build_yml
    for fw, old, new, _ in changes:
        updated = set_version(updated, fw, old, new)
    # Check the edit before it is written: only the intended versions may differ
    expected = pinned | {fw.key: new for fw, _, new, _ in changes}
    if pinned_versions(updated) != expected:
        raise UpdateError("build.yml was not updated as expected")

    if not args.check_only:
        args.build_yml.write_text(updated, encoding="utf-8")
    if args.pr_body_file:
        args.pr_body_file.write_text(pr_body(changes), encoding="utf-8")
    title = "Update MITRE frameworks: " + ", ".join(
        f"{fw.label} {new}" for fw, _, new, _ in changes
    )
    write_github_output(changed="true", pr_title=title)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (UpdateError, requests.RequestException) as e:
        print(f"::error::{e}")
        sys.exit(1)
