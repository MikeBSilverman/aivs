"""Two builds of one commit give the same bill of materials (NFR-T2).

A member firm diffs SBOMs between releases to see which dependency moved; that
only means something if an unchanged lockfile gives byte-identical output. The
script promised it in a comment and nothing checked it. Here it is built twice,
from scratch, and compared byte for byte.

Marked ``e2e`` because it installs the runtime environment twice from the
lockfile, which takes minutes and the network; it needs no stack.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[4] / "scripts" / "generate-sbom.sh"


def _build(out: Path) -> bytes:
    subprocess.run([str(_SCRIPT), str(out)], check=True, capture_output=True, timeout=900)  # noqa: S603 - our own script, fixed arguments
    return (out / "aivs-server-sbom.cdx.json").read_bytes()


@pytest.mark.e2e
@pytest.mark.requirement("NFR-T2")
def test_two_builds_of_one_commit_give_the_same_sbom(tmp_path):
    first = _build(tmp_path / "first")
    second = _build(tmp_path / "second")

    assert first, "the SBOM was empty"
    assert first == second
