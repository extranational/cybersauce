"""Curation: metrics against a seeded corpus, verdict parsing, worker flows."""
from datetime import datetime, timedelta, timezone

from cybersauce import screen, store
from cybersauce.curation import evaluate
from cybersauce.curation.verdict import parse_verdict
from cybersauce.models import Item
from cybersauce.workers import curate

from pathlib import Path

from conftest import make_config, make_item

ROOT = Path(__file__).resolve().parents[1]


# --- corpus + metrics -----------------------------------------------------------

def seed_corpus(conn):
    items = [
        make_item(
            1,
            link="https://news.example/breach-at-acme",
            title="Massive breach at Acme Corp exposes 10M records",
            raw_html='<a href="https://research.example/acme-writeup">writeup</a>',
        ),
        make_item(
            2,
            link="https://news.example/new-cve",
            title="CVE-2026-9999 exploited in the wild",
        ),
    ]
    keys = store.insert_raw_items(conn, items)
    screen.screen_items(conn, keys, make_config())
    return store.select_vetted_since(conn, "")


def post(title, link, published=None, summary=""):
    return {"title": title, "link": link, "published": published, "summary": summary}


def test_overlap_by_url_and_title(conn):
    corpus = seed_corpus(conn)
    posts = [
        post("same story", "https://news.example/breach-at-acme/"),  # URL match
        post("CVE-2026-9999 exploited in the wild now", "https://cand.example/a"),  # title
        post("totally new research nobody covered", "https://cand.example/b"),  # novel
    ]
    m = evaluate.compute_metrics(posts, corpus, title_similarity=0.6)
    assert m.posts == 3
    assert m.overlap_rate == 2 / 3
    assert abs(m.novelty_rate - 1 / 3) < 1e-9


def test_overlap_by_shared_outbound_link(conn):
    corpus = seed_corpus(conn)
    posts = [post("our acme analysis", "https://research.example/acme-writeup")]
    m = evaluate.compute_metrics(posts, corpus, title_similarity=0.9)
    assert m.overlap_rate == 1.0


def test_scoop_rate(conn):
    corpus = seed_corpus(conn)  # first_seen = now
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    tomorrow = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    posts = [
        post("scooped it", "https://news.example/breach-at-acme", published=yesterday),
        post("late to it", "https://news.example/new-cve", published=tomorrow),
    ]
    m = evaluate.compute_metrics(posts, corpus, title_similarity=0.9)
    assert m.overlap_rate == 1.0
    assert m.scoop_rate == 0.5  # one of two matches published before our first sighting


def test_cadence(conn):
    corpus = seed_corpus(conn)
    start = datetime.now(timezone.utc) - timedelta(days=7)
    posts = [
        post(f"p{i}", f"https://cand.example/{i}", published=(start + timedelta(days=i)).isoformat())
        for i in range(8)
    ]
    m = evaluate.compute_metrics(posts, corpus, title_similarity=0.6)
    assert 7 <= m.cadence_per_week <= 9


def test_empty_history():
    m = evaluate.compute_metrics([], [], title_similarity=0.6)
    assert m.posts == 0 and m.overlap_rate == 0.0


# --- verdict parsing ---------------------------------------------------------------

def test_parse_verdict_plain_json():
    assert parse_verdict('{"verdict": "accept", "reason": "solid researcher"}') == {
        "verdict": "accept",
        "reason": "solid researcher",
    }


def test_parse_verdict_fenced_json():
    assert parse_verdict('```json\n{"verdict": "defer", "reason": "thin history"}\n```')[
        "verdict"
    ] == "defer"


def test_parse_verdict_garbage_and_bad_values():
    assert parse_verdict("I think we should accept this one!") is None
    assert parse_verdict('{"verdict": "maybe", "reason": "?"}') is None
    assert parse_verdict('{"verdict": [oops') is None


# --- worker flows --------------------------------------------------------------------

def add_candidate(conn, url="https://candblog.example/feed", kind="rss", status="pending"):
    with conn:
        cur = conn.execute(
            "INSERT INTO candidates (kind, handle, url, status, first_seen)"
            " VALUES (?, ?, ?, ?, ?)",
            (kind, "candblog.example", url, status, "2026-07-01T00:00:00+00:00"),
        )
        conn.execute(
            "INSERT INTO observations (candidate_id, provenance, platform_kind,"
            " handle, url, evidence, observed_at, status)"
            " VALUES (?, 'inbox', ?, 'candblog.example', ?, 'inbox drop: candblog.example',"
            " '2026-07-01T00:00:00+00:00', 'vetted')",
            (cur.lastrowid, kind, url),
        )
    return cur.lastrowid


def patch_history(monkeypatch, items_or_exc):
    async def fake_fetch_histories(queue, config):
        return {c["id"]: items_or_exc for c in queue}

    monkeypatch.setattr(curate, "_fetch_histories", fake_fetch_histories)


def history_items(n=3):
    return [
        make_item(
            i,
            source="candidate",
            link=f"https://candblog.example/post{i}",
            title=f"Novel research part {i}",
        )
        for i in range(1, n + 1)
    ]


def test_accept_becomes_approved_not_live(conn, monkeypatch, capsys):
    cand_id = add_candidate(conn)
    seed_corpus(conn)
    patch_history(monkeypatch, history_items())
    monkeypatch.setattr(
        curate.verdict_mod,
        "request_verdict",
        lambda prompt, config: {"verdict": "accept", "reason": "great signal"},
    )
    posted = {}
    monkeypatch.setattr(
        curate.slack, "post", lambda text, ch, tok: posted.setdefault("text", text) or 1
    )
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")

    code = curate.run([], make_config(root=ROOT), conn)
    assert code == 0
    row = conn.execute("SELECT * FROM candidates").fetchone()
    assert row["status"] == "approved"  # awaiting human, not accepted
    assert "candidates approve" in posted["text"]
    # history staged + screened
    vetted = store.candidate_items_by_status(conn, cand_id, "vetted")
    assert len(vetted) == 3


def test_reject_is_terminal_and_defer_sets_date(conn, monkeypatch):
    add_candidate(conn, url="https://a.example/feed")
    add_candidate(conn, url="https://b.example/feed")
    seed_corpus(conn)
    patch_history(monkeypatch, history_items())
    verdicts = iter(
        [
            {"verdict": "reject", "reason": "aggregator spam"},
            {"verdict": "defer", "reason": "thin history"},
        ]
    )
    monkeypatch.setattr(
        curate.verdict_mod, "request_verdict", lambda prompt, config: next(verdicts)
    )
    monkeypatch.setattr(curate.slack, "post", lambda *a: 1)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")

    assert curate.run([], make_config(root=ROOT), conn) == 0
    rows = {r["url"]: r for r in conn.execute("SELECT * FROM candidates")}
    assert rows["https://a.example/feed"]["status"] == "rejected"
    deferred = rows["https://b.example/feed"]
    assert deferred["status"] == "pending" and deferred["deferred_until"] > datetime.now(
        timezone.utc
    ).isoformat()
    # deferred candidate is out of the queue until its date passes
    assert store.curation_queue(conn, 10) == []


def http_error(code):
    import httpx

    req = httpx.Request("GET", "https://cand.example/feed")
    resp = httpx.Response(code, request=req)
    return httpx.HTTPStatusError(f"HTTP {code}", request=req, response=resp)


def test_dead_feed_auto_rejects_without_llm(conn, monkeypatch):
    add_candidate(conn)
    patch_history(monkeypatch, http_error(404))  # permanently gone
    called = {}
    monkeypatch.setattr(
        curate.verdict_mod,
        "request_verdict",
        lambda prompt, config: called.setdefault("llm", True),
    )
    monkeypatch.setattr(curate.slack, "post", lambda *a: 1)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")

    assert curate.run([], make_config(root=ROOT), conn) == 0
    row = conn.execute("SELECT * FROM candidates").fetchone()
    assert row["status"] == "rejected"
    assert "history fetch failed" in row["verdict_reason"]
    assert "llm" not in called


def test_transient_fetch_failure_defers_not_rejects(conn, monkeypatch):
    """A rate limit or server blip must never terminally reject a candidate."""
    import httpx

    for exc in (http_error(429), http_error(503), httpx.ConnectTimeout("timed out")):
        conn.execute("DELETE FROM observations")
        conn.execute("DELETE FROM candidates")
        add_candidate(conn)
        patch_history(monkeypatch, exc)
        monkeypatch.setattr(curate.slack, "post", lambda *a: 1)
        monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")

        assert curate.run([], make_config(root=ROOT), conn) == 0
        row = conn.execute("SELECT * FROM candidates").fetchone()
        assert row["status"] == "pending", f"{exc!r} should defer"
        assert row["deferred_until"] is not None
        assert "history fetch failed" in row["verdict_reason"]


def test_verdict_persists_metrics(conn, monkeypatch):
    import json

    add_candidate(conn)
    seed_corpus(conn)
    patch_history(monkeypatch, history_items())
    monkeypatch.setattr(
        curate.verdict_mod,
        "request_verdict",
        lambda prompt, config: {"verdict": "accept", "reason": "great"},
    )
    posted = {}
    monkeypatch.setattr(
        curate.slack, "post", lambda text, ch, tok: posted.setdefault("text", text) or 1
    )
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")

    assert curate.run([], make_config(root=ROOT), conn) == 0
    row = conn.execute("SELECT * FROM candidates").fetchone()
    m = json.loads(row["metrics"])
    assert m["posts"] == 3 and 0 <= m["novelty_rate"] <= 1
    # Slack summary carries the metrics and the show/approve commands
    assert "novel" in posted["text"] and "candidates show" in posted["text"]


def test_llm_failure_leaves_pending(conn, monkeypatch):
    add_candidate(conn)
    seed_corpus(conn)
    patch_history(monkeypatch, history_items())

    def boom(prompt, config):
        raise RuntimeError("model overloaded")

    monkeypatch.setattr(curate.verdict_mod, "request_verdict", boom)
    assert curate.run([], make_config(root=ROOT), conn) == curate.EXIT_LLM
    row = conn.execute("SELECT * FROM candidates").fetchone()
    assert row["status"] == "pending"


def test_dry_run_persists_nothing(conn, monkeypatch, capsys):
    cand_id = add_candidate(conn)
    seed_corpus(conn)
    patch_history(monkeypatch, history_items())
    monkeypatch.setattr(
        curate.verdict_mod,
        "request_verdict",
        lambda prompt, config: {"verdict": "accept", "reason": "great"},
    )
    called = {}
    monkeypatch.setattr(curate.slack, "post", lambda *a: called.setdefault("posted", 1))

    assert curate.run([], make_config(root=ROOT), conn, dry_run=True) == 0
    out = capsys.readouterr().out
    assert "metrics" in out and "approved:" in out
    row = conn.execute("SELECT * FROM candidates").fetchone()
    assert row["status"] == "pending"  # unchanged
    assert store.candidate_items_by_status(conn, cand_id, "vetted") == []
    assert "posted" not in called
    assert store.latest_run(conn, "curate") is None


def test_human_gate(conn):
    cand_id = add_candidate(conn, status="approved")
    row = store.gate_candidate(conn, cand_id, accept=True)
    assert row["handle"] == "candblog.example"
    assert conn.execute("SELECT status FROM candidates").fetchone()["status"] == "accepted"


def test_human_gate_rejects_non_approved(conn):
    import pytest

    cand_id = add_candidate(conn, status="pending")
    with pytest.raises(ValueError, match="not 'approved'"):
        store.gate_candidate(conn, cand_id, accept=True)
    # but a human can reject at any stage
    store.gate_candidate(conn, cand_id, accept=False)
    assert conn.execute("SELECT status FROM candidates").fetchone()["status"] == "rejected"


def test_max_per_run_caps_queue(conn, monkeypatch):
    for i in range(5):
        add_candidate(conn, url=f"https://c{i}.example/feed")
    assert len(store.curation_queue(conn, 3)) == 3
