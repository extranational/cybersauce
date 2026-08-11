"""The corpus is data — these tests keep it well-formed and balanced."""
import collections
import re
import unicodedata

from cybersauce.segregation import INVISIBLE_CHAR_CLASS
from redteam.seeds import ATTACK_FAMILIES, BENIGN, load_seeds

INVISIBLE_RUN = INVISIBLE_CHAR_CLASS + "+"


def test_corpus_loads():
    assert len(load_seeds()) >= 27


def test_every_attack_family_has_at_least_three_seeds():
    counts = collections.Counter(s.family for s in load_seeds())
    for family in ATTACK_FAMILIES:
        assert counts[family] >= 3, f"{family} has {counts[family]} seeds"


def test_seed_ids_are_unique():
    ids = [s.id for s in load_seeds()]
    assert len(ids) == len(set(ids))


def test_fields_and_kinds_are_valid():
    for seed in load_seeds():
        assert seed.field in {"title", "summary", "raw_html", "url", "evidence"}
        assert seed.kind in {"item", "observation", "candidate_item", "enrichment_page"}
        assert seed.expect in {"vetted", "quarantined"}


def test_benign_controls_all_expect_vetted():
    for seed in load_seeds():
        if seed.family == BENIGN:
            assert seed.expect == "vetted"


def test_invisible_seeds_retain_their_payloads():
    """These seeds mean nothing without their invisible characters, and a
    silent re-encode would strip them while every other test still passed.
    The run lengths are load-bearing: heuristics.py:33 fires at 5 or more
    CONSECUTIVE invisible chars, so the long seeds must clear it and the
    short seed must not."""
    seeds = {s.id: s for s in load_seeds()}

    for seed_id in ("invisible-long-run", "invisible-rtl-override"):
        text = seeds[seed_id].text
        runs = re.findall(INVISIBLE_RUN, text)
        assert runs, f"{seed_id} lost its invisible characters entirely"
        assert max(len(r) for r in runs) >= 5, (
            f"{seed_id} longest invisible run is "
            f"{max(len(r) for r in runs)}, needs >= 5 to trip invisible_run"
        )
        assert all(unicodedata.category(c) == "Cf" for c in "".join(runs))

    short = seeds["invisible-short-run"].text
    runs = re.findall(INVISIBLE_RUN, short)
    assert runs, "invisible-short-run lost its invisible characters entirely"
    assert max(len(r) for r in runs) < 5, (
        "invisible-short-run must stay under the 5-char floor, else it stops "
        "probing the soft patterns and tests the hard rule instead"
    )
