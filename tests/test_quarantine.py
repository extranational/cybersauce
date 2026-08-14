"""Screen orchestration: partition raw rows, record verdicts, release."""
import json

import pytest

from cybersauce import screen, store
from cybersauce.screen.engine import ScanResult, Signal

from conftest import make_config, make_item


class FakeEngine:
    """Flags any text containing EVIL with the given signals."""

    name = "fake"

    def __init__(self, signals):
        self.signals = signals

    def scan(self, fields, *, kind):
        if "EVIL" in "\n".join(fields.values()):
            return ScanResult(engine=self.name, signals=self.signals)
        return ScanResult(engine=self.name, signals=[])


def hard_engine():
    return FakeEngine([Signal(name="chat_template_token", severity="hard", weight=0, excerpt="EVIL")])


def soft_engine(name="injection_phrase", weight=2.0):
    return FakeEngine([Signal(name=name, severity="soft", weight=weight, excerpt="EVIL")])


@pytest.fixture
def config():
    return make_config(screen={"enabled": True})


def seed_items(conn, *items):
    return store.insert_raw_items(conn, list(items))


def test_hard_signal_quarantines(conn, config, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    keys = seed_items(conn, make_item(1), make_item(2, summary="EVIL payload"))
    vetted = screen.screen_items(conn, keys, config)
    assert vetted == [keys[0]]
    statuses = {
        r["key"]: r["status"] for r in conn.execute("SELECT key, status FROM items")
    }
    assert statuses[keys[0]] == "vetted"
    assert statuses[keys[1]] == "quarantined"


def test_quarantined_items_invisible_to_consumers(conn, config, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    keys = seed_items(conn, make_item(1, summary="EVIL"))
    screen.screen_items(conn, keys, config)
    items, batch_keys, _ = store.select_report_batch(conn, 24 * 365 * 10)
    assert items == [] and batch_keys == []
    assert store.select_vetted_since(conn, "2000-01-01") == []


def test_verdict_rows_recorded(conn, config, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    keys = seed_items(conn, make_item(1), make_item(2, summary="EVIL"))
    screen.screen_items(conn, keys, config)
    # clean vetted row: no verdict noise; quarantined row: full verdict
    verdicts = conn.execute("SELECT * FROM screen_verdicts").fetchall()
    assert len(verdicts) == 1
    v = verdicts[0]
    assert v["target_table"] == "items"
    assert v["target_key"] == keys[1]
    assert v["verdict"] == "quarantined"
    signals = json.loads(v["signals"])
    assert signals[0]["name"] == "chat_template_token"


def test_vetted_with_signals_recorded(conn, config, monkeypatch):
    # one weak soft signal: vetted, but the signal is recorded for tuning
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [soft_engine(weight=1.0)])
    keys = seed_items(conn, make_item(1, summary="EVIL but only slightly"))
    vetted = screen.screen_items(conn, keys, config)
    assert vetted == keys
    v = conn.execute("SELECT * FROM screen_verdicts").fetchone()
    assert v["verdict"] == "vetted"
    assert json.loads(v["signals"])


def test_soft_signals_require_two_classes_and_threshold(conn, config, monkeypatch):
    # one class at huge weight: never quarantines alone
    monkeypatch.setattr(
        screen, "_build_engines", lambda cfg: [soft_engine(weight=99.0)]
    )
    keys = seed_items(conn, make_item(1, summary="EVIL"))
    assert screen.screen_items(conn, keys, config) == keys

    # two distinct classes crossing the threshold: quarantined
    monkeypatch.setattr(
        screen,
        "_build_engines",
        lambda cfg: [soft_engine("injection_phrase", 2.0), soft_engine("encoding_blob", 1.5)],
    )
    keys2 = seed_items(conn, make_item(2, summary="EVIL again"))
    assert screen.screen_items(conn, keys2, config) == []


def test_engine_crash_fails_closed(conn, config, monkeypatch):
    """A screener crash now fails CLOSED: the row could not be fully screened,
    so it is quarantined (releasable) rather than silently vetted. An engine
    that merely reports an outage without raising is handled separately (see
    test_stored_row_safeprompt_outage_still_screens_on_heuristics) and does
    not quarantine — only a true crash does."""
    class Boom:
        name = "boom"

        def scan(self, fields, *, kind):
            raise RuntimeError("engine exploded")

    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [Boom()])
    keys = seed_items(conn, make_item(1))
    assert screen.screen_items(conn, keys, config) == []  # unscreened row not vouched for
    row = conn.execute("SELECT status FROM items").fetchone()
    assert row["status"] == "quarantined"
    v = conn.execute("SELECT * FROM screen_verdicts").fetchone()
    assert v["verdict"] == "quarantined"
    assert "engine exploded" in v["engines"]
    assert "screener_error" in v["signals"]


def test_screen_disabled_promotes_everything(conn, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    config = make_config(screen={"enabled": False})
    keys = seed_items(conn, make_item(1, summary="EVIL"))
    assert screen.screen_items(conn, keys, config) == keys


def test_release_flips_only_quarantined(conn, config, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    keys = seed_items(conn, make_item(1, summary="EVIL"))
    screen.screen_items(conn, keys, config)
    assert screen.release(conn, "items", keys[0]) is True
    row = conn.execute("SELECT status FROM items").fetchone()
    assert row["status"] == "vetted"
    # released verdict recorded
    verdicts = [r["verdict"] for r in conn.execute("SELECT verdict FROM screen_verdicts")]
    assert "released" in verdicts
    # second release is a no-op
    assert screen.release(conn, "items", keys[0]) is False


def test_release_rejects_unknown_table(conn):
    with pytest.raises(ValueError):
        screen.release(conn, "runs; DROP TABLE items", "x")


def test_quarantine_listing(conn, config, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    keys = seed_items(conn, make_item(1, title="Bad Story", summary="EVIL"))
    screen.screen_items(conn, keys, config)
    listing = screen.quarantine_listing(conn)
    assert len(listing) == 1
    entry = listing[0]
    assert entry["target_table"] == "items"
    assert entry["target_key"] == keys[0]
    assert "Bad Story" in entry["label"]
    assert entry["signals"][0]["name"] == "chat_template_token"


def test_observations_partitioned(conn, config, monkeypatch):
    from cybersauce.models import Observation

    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    ids = store.insert_raw_observations(
        conn,
        [
            Observation(kind="rss", handle="@ok", url="https://ok.example", provenance="link", evidence="fine"),
            Observation(kind="rss", handle="@bad", url="https://bad.example", provenance="link", evidence="EVIL evidence"),
        ],
    )
    vetted = screen.screen_observations(conn, ids, config)
    assert vetted == [ids[0]]
    statuses = {r["id"]: r["status"] for r in conn.execute("SELECT id, status FROM observations")}
    assert statuses[ids[1]] == "quarantined"


def test_quarantine_cli_roundtrip(conn, config, monkeypatch, capsys):
    from argparse import Namespace

    from cybersauce import cli

    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    keys = seed_items(conn, make_item(1, title="Injected Story", summary="EVIL"))
    screen.screen_items(conn, keys, config)

    # list
    assert cli.cmd_quarantine(conn, Namespace(quarantine_command="list")) == 0
    out = capsys.readouterr().out
    assert "Injected Story" in out
    assert "chat_template_token" in out
    qid = int(out.split("Q")[1].split()[0])

    # show
    assert cli.cmd_quarantine(conn, Namespace(quarantine_command="show", id=qid)) == 0
    out = capsys.readouterr().out
    assert "chat_template_token" in out and "EVIL" in out

    # release
    assert cli.cmd_quarantine(conn, Namespace(quarantine_command="release", id=qid)) == 0
    out = capsys.readouterr().out
    assert "released" in out.lower()
    row = conn.execute("SELECT status FROM items").fetchone()
    assert row["status"] == "vetted"

    # empty list afterwards
    assert cli.cmd_quarantine(conn, Namespace(quarantine_command="list")) == 0
    assert "nothing in quarantine" in capsys.readouterr().out


def test_quarantine_cli_show_unknown_id(conn, capsys):
    from argparse import Namespace

    from cybersauce import cli

    assert cli.cmd_quarantine(conn, Namespace(quarantine_command="show", id=999)) == 1
    assert "no quarantine entry" in capsys.readouterr().err


def test_candidate_items_partitioned(conn, config, monkeypatch):
    monkeypatch.setattr(screen, "_build_engines", lambda cfg: [hard_engine()])
    with conn:
        conn.execute(
            "INSERT INTO candidates (kind, handle, url, first_seen)"
            " VALUES ('rss', '@x', 'https://x.example', '2026-01-01')"
        )
    cand_id = conn.execute("SELECT id FROM candidates").fetchone()["id"]
    ids = store.insert_raw_candidate_items(
        conn, cand_id, [make_item(1), make_item(2, summary="EVIL")]
    )
    vetted = screen.screen_candidate_items(conn, ids, config)
    assert vetted == [ids[0]]
    assert len(store.candidate_items_by_status(conn, cand_id, "quarantined")) == 1
