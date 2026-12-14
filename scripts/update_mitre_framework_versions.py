#!/usr/bin/env python3
"""Update the MITRE ATT&CK and MITRE ATLAS versions pinned in build.yml.

build.yml pins the versions of the external MITRE datasets that
``frameworks.mitre`` IDs in detections are validated against:

    frameworks:
        mitre:
            attack:
                version: "20.1"        # release tag ATT&CK-v20.1 of mitre/cti
            atlas:
                version: "v2026.11"    # release tag v2026.11 of mitre-atlas/atlas-data

This script looks up the latest stable release of each dataset on GitHub. If it
is newer than the pinned version (and the dataset file contentctl-ng downloads
exists for that release), it rewrites the version in build.yml, together with
the example version in the comments next to it. It only ever moves a pin
forward. A pin that is already ahead of the latest release is left alone.

It is used by .github/workflows/update_mitre_framework_versions.yml, which opens
a pull request with the result. It uses only the Python standard library.

Outputs, when running inside GitHub Actions (written to $GITHUB_OUTPUT):
    changed          "true" if at least one version should change, else "false"
    pr_title         a pull request title (only when changed is "true")
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

GITHUB_API = "https://api.github.com"
REQUEST_TIMEOUT_SECONDS = 30

# Both are used as outputs and are written into build.yml, so everything that
# comes from the network must match one of these before it is used.
ATTACK_VERSION_RE = re.compile(r"^(\d+)\.(\d+)$")
ATLAS_VERSION_RE = re.compile(r"^v(\d+)\.(\d+)(?:\.(\d+))?$")
ATTACK_TAG_RE = re.compile(r"^ATT&CK-v(\d+\.\d+)$")
ATLAS_TAG_RE = re.compile(r"^(v\d+\.\d+(?:\.\d+)?)$")


@dataclass(frozen=True)
class Framework:
    """How one MITRE dataset is released, pinned and downloaded."""

    key: str  # the key under frameworks.mitre in build.yml
    label: str
    repo: str  # GitHub owner/name that publishes the releases
    version_re: re.Pattern[str]  # the format of the value in build.yml
    tag_re: re.Pattern[str]  # release tags that are versions of this dataset
    tag_to_version: Callable[[str], str]
    dataset_url: Callable[[str], str]  # the file contentctl-ng downloads
    # (old, new) -> the strings to replace in the comments of that block
    comment_replacements: Callable[[str, str], list[tuple[str, str]]]


ATTACK = Framework(
    key="attack",
    label="MITRE ATT&CK",
    repo="mitre/cti",
    version_re=ATTACK_VERSION_RE,
    tag_re=ATTACK_TAG_RE,
    tag_to_version=lambda tag: ATTACK_TAG_RE.match(tag).group(1),  # type: ignore[union-attr]
    dataset_url=lambda v: (
        f"https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v{v}"
        "/enterprise-attack/enterprise-attack.json"
    ),
    comment_replacements=lambda old, new: [
        (f"ATT%26CK-v{old}", f"ATT%26CK-v{new}"),
        (f"ATT&CK-v{old}", f"ATT&CK-v{new}"),
    ],
)

ATLAS = Framework(
    key="atlas",
    label="MITRE ATLAS",
    repo="mitre-atlas/atlas-data",
    version_re=ATLAS_VERSION_RE,
    tag_re=ATLAS_TAG_RE,
    tag_to_version=lambda tag: tag,
    dataset_url=lambda v: (
        f"https://raw.githubusercontent.com/mitre-atlas/atlas-data/{v}/dist/ATLAS.yaml"
    ),
    comment_replacements=lambda old, new: [
        (f"/atlas-data/{old}/", f"/atlas-data/{new}/"),
    ],
)

FRAMEWORKS = (ATTACK, ATLAS)

VERSION_LINE_RE = re.compile(
    r"""^(?P<prefix>\s+version:\s*)(?P<q>["']?)(?P<value>[^"'#\s]+)(?P=q)(?P<suffix>\s*(?:\#.*)?)$"""
)


class UpdateError(Exception):
    """A problem that should fail the job rather than be skipped silently."""


def version_key(fw: Framework, version: str) -> tuple[int, ...]:
    """Turn a version string into a tuple that can be compared numerically."""
    match = fw.version_re.match(version)
    if match is None:
        raise UpdateError(
            f"{fw.label} version {version!r} does not match the expected format "
            f"{fw.version_re.pattern}"
        )
    return tuple(int(part or 0) for part in match.groups())


def http_get(url: str, token: str | None, method: str = "GET") -> bytes:
    request = urllib.request.Request(url, method=method)
    request.add_header("User-Agent", "update-mitre-framework-versions")
    if url.startswith(GITHUB_API):
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return response.read()


def latest_release(fw: Framework, token: str | None) -> tuple[str, str]:
    """Return (version, release_url) of the highest stable release of a dataset.

    The highest version is used, not the most recently published release: the
    publication order of the upstream releases is not always the version order.
    """
    url = f"{GITHUB_API}/repos/{fw.repo}/releases?per_page=100"
    try:
        releases = json.loads(http_get(url, token))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        raise UpdateError(f"Could not list the releases of {fw.repo}: {e}") from e

    best: tuple[tuple[int, ...], str, str] | None = None
    for release in releases:
        if release.get("draft") or release.get("prerelease"):
            continue
        tag = release.get("tag_name", "")
        if fw.tag_re.match(tag) is None:
            continue
        version = fw.tag_to_version(tag)
        key = version_key(fw, version)
        if best is None or key > best[0]:
            best = (key, version, str(release.get("html_url", "")))
    if best is None:
        raise UpdateError(f"No stable {fw.label} release found in {fw.repo}")
    return best[1], best[2]


def dataset_exists(fw: Framework, version: str, token: str | None) -> bool:
    """True if the file that contentctl-ng downloads exists for this version."""
    url = fw.dataset_url(version)
    try:
        http_get(url, token, method="HEAD")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise UpdateError(f"Could not check {url}: HTTP {e.code}") from e
    except (urllib.error.URLError, TimeoutError) as e:
        raise UpdateError(f"Could not check {url}: {e}") from e
    return True


def find_block(lines: list[str], fw: Framework) -> tuple[int, int, int]:
    """Locate frameworks.mitre.<key> in build.yml.

    Returns (version_line_index, block_start, block_end), where the block is the
    lines after the "<key>:" line that are indented deeper than it.
    """

    def indent(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def is_content(line: str) -> bool:
        return bool(line.strip()) and not line.lstrip().startswith("#")

    def child_block(parent: int, name: str) -> tuple[int, int]:
        """The (start, end) of the lines under `name:` that follow line `parent`."""
        # parent == -1 means the top level of the document
        parent_indent = indent(lines[parent]) if parent >= 0 else -1
        start = parent + 1
        end = len(lines)
        for i in range(start, len(lines)):
            if is_content(lines[i]) and indent(lines[i]) <= parent_indent:
                end = i
                break
        for i in range(start, end):
            if not re.match(rf"^\s*{name}:\s*(#.*)?$", lines[i]):
                continue
            # At the top level the key must start at column 0. Otherwise it must be
            # nested under the parent.
            is_child = (
                indent(lines[i]) == 0
                if parent < 0
                else indent(lines[i]) > parent_indent
            )
            if is_child:
                key_indent = indent(lines[i])
                block_end = end
                for j in range(i + 1, end):
                    if is_content(lines[j]) and indent(lines[j]) <= key_indent:
                        block_end = j
                        break
                return i, block_end
        raise UpdateError(f"Could not find '{name}:' in build.yml")

    frameworks_line, _ = child_block(-1, "frameworks")
    mitre_line, _ = child_block(frameworks_line, "mitre")
    key_line, block_end = child_block(mitre_line, fw.key)

    version_lines = [
        i for i in range(key_line + 1, block_end) if VERSION_LINE_RE.match(lines[i])
    ]
    if len(version_lines) != 1:
        raise UpdateError(
            f"Expected exactly one 'version:' under frameworks.mitre.{fw.key} in "
            f"build.yml, found {len(version_lines)}"
        )
    return version_lines[0], key_line + 1, block_end


def update_lines(lines: list[str], fw: Framework, new_version: str) -> str:
    """Rewrite the version of one framework in place. Returns the old version."""
    version_index, block_start, block_end = find_block(lines, fw)
    match = VERSION_LINE_RE.match(lines[version_index])
    assert match is not None  # find_block only returns lines that match
    old_version = match.group("value")
    quote = match.group("q") or '"'
    lines[version_index] = (
        f"{match.group('prefix')}{quote}{new_version}{quote}{match.group('suffix')}"
    )
    # The comments next to the version show an example release tag and URL
    for i in range(block_start, block_end):
        if i == version_index:
            continue
        for old, new in fw.comment_replacements(old_version, new_version):
            lines[i] = lines[i].replace(old, new)
    return old_version


def read_current_version(text: str, fw: Framework) -> str:
    lines = text.split("\n")
    version_index, _, _ = find_block(lines, fw)
    match = VERSION_LINE_RE.match(lines[version_index])
    assert match is not None
    return match.group("value")


def build_pr_body(changes: list[dict[str, str]]) -> str:
    rows = "\n".join(
        f"| {c['label']} | `{c['old']}` | [`{c['new']}`]({c['release_url']}) |"
        for c in changes
    )
    return (
        "This PR was opened automatically by the "
        "`update_mitre_framework_versions` workflow. A newer stable release of at "
        "least one MITRE dataset is available.\n\n"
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


def write_github_output(values: dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        for key, value in values.items():
            if "\n" in value:
                raise UpdateError(f"Refusing to write multi-line output {key}")
            f.write(f"{key}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--build-yml", type=Path, default=Path("build.yml"))
    parser.add_argument(
        "--pr-body-file",
        type=Path,
        help="Write the pull request description to this file when a change is needed",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Report what would change, but do not modify build.yml",
    )
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    text = args.build_yml.read_text(encoding="utf-8")
    lines = text.split("\n")

    changes: list[dict[str, str]] = []
    for fw in FRAMEWORKS:
        current = read_current_version(text, fw)
        current_key = version_key(fw, current)
        latest, release_url = latest_release(fw, token)
        latest_key = version_key(fw, latest)
        print(f"{fw.label}: pinned {current}, latest release {latest}")

        if latest_key <= current_key:
            print(f"  {fw.label} is up to date")
            continue
        if not dataset_exists(fw, latest, token):
            print(
                f"::warning::{fw.label} {latest} is released, but {fw.dataset_url(latest)} "
                "does not exist. Not updating."
            )
            continue
        print(f"  {fw.label} will be updated: {current} -> {latest}")
        changes.append(
            {
                "label": fw.label,
                "key": fw.key,
                "old": current,
                "new": latest,
                "release_url": release_url,
            }
        )

    if not changes:
        write_github_output({"changed": "false"})
        return 0

    by_key = {fw.key: fw for fw in FRAMEWORKS}
    for change in changes:
        update_lines(lines, by_key[change["key"]], change["new"])
    new_text = "\n".join(lines)

    # Check the edit before it is written: the new versions must be what a reader
    # of the file now gets, and nothing else may have changed
    for fw in FRAMEWORKS:
        expected = next((c["new"] for c in changes if c["key"] == fw.key), None)
        expected = expected or read_current_version(text, fw)
        if read_current_version(new_text, fw) != expected:
            raise UpdateError(f"{fw.label} version was not updated correctly")

    if not args.check_only:
        args.build_yml.write_text(new_text, encoding="utf-8")
    if args.pr_body_file:
        args.pr_body_file.write_text(build_pr_body(changes), encoding="utf-8")

    title = "Update MITRE frameworks: " + ", ".join(
        f"{c['label']} {c['new']}" for c in changes
    )
    write_github_output({"changed": "true", "pr_title": title})
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except UpdateError as e:
        print(f"::error::{e}")
        sys.exit(1)
