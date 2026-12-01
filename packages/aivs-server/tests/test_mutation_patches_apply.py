"""Every mutation proof still applies to the code it proves.

A proof is re-run only when ``scripts/mutation-check.sh`` runs it: on purpose,
or nightly in CI over what has been pushed. Between those, a commit that moves
the lines around a patch's hunk leaves the proof unable to apply, and nothing
says so. Two did exactly that on 2026-12-01 (M922 beside the offboarding scrub,
M850 after the event-name refactor), and were found only by a full mutation run
an hour later (T1, T19), although CLAUDE.md section 2 already said to run the
patches whose target a commit changes. This makes the check part of the suite,
so it fails where the drift is made.

It asks only whether each patch applies (``git apply --check``), not whether
it is killed; that is still the mutation runner's job.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
PATCHES = sorted((REPO / "packages/aivs-server/tests/mutations").glob("*.patch"))

#: Fewer than this, and the glob did not find the directory.
PATCH_FLOOR = 700


def test_the_patches_were_found():
    assert len(PATCHES) >= PATCH_FLOOR, len(PATCHES)


@pytest.mark.skipif(shutil.which("git") is None, reason="git is needed to check a patch")
def test_every_mutation_patch_applies_to_the_tree():
    not_applying = [
        patch.name
        for patch in PATCHES
        if subprocess.run(  # noqa: S603 - fixed argv, the paths come from the repository's own glob
            ["git", "apply", "--check", str(patch)],  # noqa: S607 - git on PATH, as for the runner
            cwd=REPO,
            capture_output=True,
            check=False,
        ).returncode
        != 0
    ]
    assert not_applying == [], (
        "these proofs no longer apply: regenerate each against the new code, keeping "
        "its defect lines (CLAUDE.md section 2, 'A patch that applies is not a patch "
        f"in the right place'): {not_applying}"
    )
