"""The spawn handover contract: how much upstream data a child agent receives.

An unscoped child must not receive a large digest of inlined bodies. Two rules hold, and a refactor
near the spawn path must not silently undo either:

  * a SCOPED handover (explicit refs, or a "narrow" role inheriting its parent's) contains ONLY the named
    entries, with bodies — so a validator proving finding 7 can't reason off finding 3's evidence;
  * an UNSCOPED handover is an INDEX — every entry listed for navigation, with on-disk paths and NO
    bodies, so the agent Reads just-in-time instead of carrying context-rot distractor load.
"""

from __future__ import annotations

import pytest

from app.knowledge import knowledge as K
from app.roles import ROLES

BODY = "BODYMARKER " + "x" * 1200


@pytest.fixture
def seeded(tmp_path):
    """A realistic pentest store: 20 findings + plans + surfaces with fat bodies."""
    base = str(tmp_path)
    for i in range(20):
        K.write_finding(base, {"title": f"Finding number {i}", "severity": "high",
                               "detail": BODY, "source_role": "vulnerability-researcher"})
    for i in range(6):
        K.write_data(base, kind="test_plan", title=f"Plan for surface {i}", body=BODY)
        K.write_data(base, kind="surface", title=f"Surface {i}", body=BODY)
    return base


# ---- role scope policy ---------------------------------------------------------------------------
def test_worker_roles_are_narrow_and_aggregators_are_broad():
    # a validator proves ONE finding and a researcher tests ONE plan — they must not inherit the world.
    assert ROLES["validator"].scope == "narrow"
    assert ROLES["vulnerability-researcher"].scope == "narrow"
    # a planner legitimately needs the whole overview; a reporter needs every finding.
    assert ROLES["attack-surface-planner"].scope == "broad"
    assert ROLES["reporter"].scope == "broad"


# ---- scoped handover -----------------------------------------------------------------------------
def test_scoped_handover_isolates_the_named_entry(seeded):
    ids = K.resolve_refs(seeded, ["Finding number 7"])
    scoped = K.digest_for(seeded, ids)
    assert "Finding number 7" in scoped
    assert "Finding number 3" not in scoped, "a scoped handover must not leak other findings"


def test_scoped_handover_still_inlines_the_body(seeded):
    # narrowing must not starve the agent: the few entries it IS given arrive with their content.
    scoped = K.digest_for(seeded, K.resolve_refs(seeded, ["Finding number 7"]))
    assert "BODYMARKER" in scoped


# ---- unscoped handover = index -------------------------------------------------------------------
def test_index_lists_every_entry_but_carries_no_bodies(seeded):
    idx = K.digest(seeded, ROLES["validator"].consumes, index_only=True)
    assert idx.count("[finding]") == 20, "navigation must be preserved — every entry still listed"
    assert "BODYMARKER" not in idx, "the index must not inline bodies"


def test_index_carries_on_disk_paths_for_just_in_time_reads(seeded):
    idx = K.digest(seeded, ROLES["validator"].consumes, index_only=True)
    assert ".md]" in idx, "each line needs its path so the agent can Read the full entry on demand"


def test_index_is_dramatically_smaller_than_the_old_inline_digest(seeded):
    kinds = ROLES["validator"].consumes
    old = K.digest(seeded, kinds)                      # previous behaviour (bodies inlined)
    idx = K.digest(seeded, kinds, index_only=True)     # current unscoped behaviour
    scoped = K.digest_for(seeded, K.resolve_refs(seeded, ["Finding number 7"]))
    assert len(idx) < len(old) * 0.5, f"index {len(idx)} vs inline {len(old)}"
    # a per-finding validator gets only its own entries.
    assert len(scoped) < len(old) * 0.1, f"scoped {len(scoped)} vs inline {len(old)}"
