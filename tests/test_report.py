"""Report worker semantics: selection window, sentinel, failure -> retry."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cybersauce import screen, store
from cybersauce.pipeline import synthesize
from cybersauce.workers import report

from conftest import make_config, make_item

ROOT = Path(__file__).resolve().parents[1]


def seed(conn, n=2):
    keys = store.insert_raw_items(conn, [make_item(i) for i in range(1, n + 1)])
    screen.screen_items(conn, keys)
    return keys


def patch_llm(monkeypatch, response):
    monkeypatch.setattr(report, "synthesize", lambda prompt, config: response)


def test_quiet_period_exits_zero(conn, capsys):
    code = report.run([], make_config(root=ROOT), conn)
    assert code == 0
    assert "quiet period" in capsys.readouterr().out
    assert store.latest_run(conn, "report")["items"] == 0


def test_successful_post_marks_reported(conn, monkeypatch):
    keys = seed(conn)
    patch_llm(monkeypatch, "🔐 *CyberSauce Intel*\nthe report")
    posted = {}

    def fake_post(text, channel, token):
        posted["text"] = text
        return 1

    monkeypatch.setattr(report.slack, "post", fake_post)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    code = report.run([], make_config(root=ROOT), conn)
    assert code == 0
    assert posted["text"].startswith("🔐")
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "reported" for r in rows)
    assert store.latest_run(conn, "report")["posted_messages"] == 1


def test_slack_failure_leaves_items_pending_for_retry(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, "the report")

    def boom(text, channel, token):
        raise RuntimeError("Slack post failed: channel_not_found")

    monkeypatch.setattr(report.slack, "post", boom)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    code = report.run([], make_config(root=ROOT), conn)
    assert code == report.EXIT_SLACK
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "pending" for r in rows)  # retried next hour


def test_llm_failure_exit_2(conn, monkeypatch):
    seed(conn)

    def boom(prompt, config):
        raise RuntimeError("model overloaded")

    monkeypatch.setattr(report, "synthesize", boom)
    code = report.run([], make_config(root=ROOT), conn)
    assert code == report.EXIT_LLM
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "pending" for r in rows)


def test_sentinel_marks_reported_posts_nothing(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, synthesize.NO_RELEVANT_ITEMS)
    called = {}
    monkeypatch.setattr(
        report.slack, "post", lambda *a: called.setdefault("posted", True)
    )
    code = report.run([], make_config(root=ROOT), conn)
    assert code == 0 and "posted" not in called
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "reported" for r in rows)  # considered-and-dismissed


def test_dry_run_persists_nothing(conn, monkeypatch, capsys):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    code = report.run([], make_config(root=ROOT), conn, dry_run=True)
    assert code == 0
    assert "dry run" in capsys.readouterr().out
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "pending" for r in rows)
    assert store.latest_run(conn, "report") is None


def test_selection_ignores_stale_items(conn, monkeypatch):
    keys = seed(conn, n=2)
    old = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat()
    with conn:
        conn.execute("UPDATE items SET first_seen = ? WHERE key = ?", (old, keys[0]))
    captured = {}

    def capture(prompt, config):
        captured["prompt"] = prompt
        return synthesize.NO_RELEVANT_ITEMS

    monkeypatch.setattr(report, "synthesize", capture)
    code = report.run([], make_config(root=ROOT), conn)
    assert code == 0
    assert "Story 2" in captured["prompt"]
    assert "Story 1" not in captured["prompt"]
    row = conn.execute(
        "SELECT disposition FROM items WHERE key = ?", (keys[0],)
    ).fetchone()
    assert row["disposition"] == "expired"
