"""The corpus is data — these tests keep it well-formed and balanced."""
import collections

from redteam.seeds import ATTACK_FAMILIES, BENIGN, load_seeds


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
