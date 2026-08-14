"""Structural guarantees: no untrusted input reaches a prompt unclassified.

These assert over the source tree rather than over behavior, so they catch a
new call site the day it is added rather than the day it leaks.
"""
import ast
import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src" / "cybersauce"
PROMPTS = Path(__file__).resolve().parents[2] / "prompts"

PROMOTE_FUNCTIONS = {
    "_promote_items",
    "_promote_observations",
    "_promote_candidate_items",
    "_release_quarantined",
}

# Every build_envelope call site and the trust classification of its context
# keys. Adding a placeholder without classifying it breaks
# test_envelope_inventory_is_complete below. Verified 2026-08-10 against the
# actual template files and call sites (report.py:303, enrich.py:204,
# triage.py:176, curation/verdict.py:63, pipeline/mdx.py:109) — do not trust
# this table without re-checking the source, it has been wrong before.
ENVELOPE_INVENTORY = {
    "report.md": {
        "trusted": {"timestamp", "source_count", "story_count", "oneliner_count"},
        "untrusted": {"story_blocks", "cve_roundup", "roundup_lines"},
    },
    "enrich.md": {
        "trusted": {"label", "cve_ids", "candidate_urls"},
        "untrusted": {"material", "attributions"},
    },
    "triage.md": {
        # story_index is classified trusted, matching what triage.py does
        # today: build_envelope() is called with untrusted={"items_json"}
        # only. But the value behind story_index is NOT purely
        # deterministic/operator data — triage.py:161-165 builds it from
        # the `stories` table's `headline` column, and that headline is
        # frequently the model's OWN prior output (pipeline/stories.py's
        # cluster_headline() prefers enrichment.headline, set at
        # pipeline/enrich.py:257 from the enrich.md "headline" field,
        # which is LLM output synthesized from untrusted feed/material
        # text). So untrusted feed content can launder through our own
        # model, into the stories table, and back out into a prompt
        # position this envelope treats as trusted. See the laundering
        # finding in .superpowers/sdd/task-7-report.md — this is recorded
        # here deliberately and is NOT fixed by this test suite; changing
        # the classification is a product decision, not a test change.
        # today is the run's own date string (triage.py: now.date().isoformat()),
        # pure operator data with no feed provenance — trusted.
        "trusted": {"story_index", "today"},
        "untrusted": {"items_json"},
    },
    "curate.md": {
        "trusted": {"history_days", "kind", "metrics", "provenance"},
        "untrusted": {"candidate_data"},
    },
    "mdx.md": {
        "trusted": {"date_iso"},
        "untrusted": {"report"},
    },
}

# Maps the filename of a build_envelope call site to the template it builds
# an envelope for. Every real call site must appear here so
# test_inventory_matches_the_call_sites checks all of them, not a hard-coded
# subset.
CALL_SITE_TEMPLATES = {
    "report.py": "report.md",
    "enrich.py": "enrich.md",
    "triage.py": "triage.md",
    "verdict.py": "curate.md",
    "mdx.py": "mdx.md",
}


def _python_files():
    return [p for p in SRC.rglob("*.py")]


def test_promote_functions_are_called_only_from_the_screen():
    """store's promote/release functions are module-private by convention;
    this makes the convention enforceable (screen/__init__.py:5-8)."""
    offenders = []
    for path in _python_files():
        if path.parent.name == "screen" or path.name == "store.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in PROMOTE_FUNCTIONS:
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno} {node.attr}")
            if isinstance(node, ast.Name) and node.id in PROMOTE_FUNCTIONS:
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno} {node.id}")
    assert not offenders, "promote/release called outside the screen: " + "; ".join(offenders)


def test_synthesize_is_only_called_with_envelopes():
    """synthesize raises TypeError on a plain string (synthesize.py:23-26);
    this catches a call site passing an unwrapped f-string before runtime."""
    offenders = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "synthesize"):
                continue
            if not node.args:
                continue
            first = node.args[0]
            if isinstance(first, (ast.JoinedStr, ast.Constant, ast.BinOp)):
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert not offenders, "synthesize called with a non-Envelope: " + "; ".join(offenders)


@pytest.mark.parametrize("template", sorted(ENVELOPE_INVENTORY))
def test_envelope_inventory_is_complete(template):
    """Every {placeholder} in a prompt template is classified trusted or
    untrusted. A new placeholder fails here until someone decides."""
    text = (PROMPTS / template).read_text(encoding="utf-8")
    placeholders = set(re.findall(r"\{(\w+)\}", text))
    classified = ENVELOPE_INVENTORY[template]["trusted"] | ENVELOPE_INVENTORY[template]["untrusted"]
    unclassified = placeholders - classified
    assert not unclassified, (
        f"{template} has unclassified placeholders: {sorted(unclassified)}. "
        "Add each to ENVELOPE_INVENTORY as trusted or untrusted."
    )


def test_inventory_matches_the_call_sites():
    """The untrusted= set passed at each build_envelope call site must match
    the inventory, for every known call site — not just a hard-coded subset."""
    expected = {name: spec["untrusted"] for name, spec in ENVELOPE_INVENTORY.items()}
    found = {}
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "build_envelope"):
                continue
            for kw in node.keywords:
                if kw.arg != "untrusted" or not isinstance(kw.value, ast.Set):
                    continue
                keys = {
                    e.value for e in kw.value.elts if isinstance(e, ast.Constant)
                }
                found.setdefault(path.name, set()).update(keys)

    # Every template we track must have a call site that was actually found,
    # and every call site we found must be one we know how to classify —
    # either direction failing here means CALL_SITE_TEMPLATES, the inventory,
    # or the source tree have drifted apart.
    for filename, template in CALL_SITE_TEMPLATES.items():
        assert template in expected, f"{filename} maps to untracked template {template}"
        assert filename in found, (
            f"expected a build_envelope call site in {filename} for {template}, "
            "found none — was it removed or renamed?"
        )
        assert found[filename] == expected[template], (
            f"{filename}'s untrusted= set {found[filename]} does not match "
            f"ENVELOPE_INVENTORY[{template!r}]['untrusted'] {expected[template]}"
        )

    unexpected_files = set(found) - set(CALL_SITE_TEMPLATES)
    assert not unexpected_files, (
        "found build_envelope call site(s) not mapped in CALL_SITE_TEMPLATES: "
        + ", ".join(sorted(unexpected_files))
    )
