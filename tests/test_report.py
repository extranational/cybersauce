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
    screen.screen_items(conn, keys, make_config())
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


MDX_CONFIG = {"enabled": True, "site_repo": "../site"}


def make_mdx(date_iso: str) -> str:
    return (
        "---\n"
        'title: "Critical RCE in WidgetServer"\n'
        'excerpt: "A critical RCE headlines this run."\n'
        f'date: "{date_iso}"\n'
        'top_category: "Vulnerabilities & CVEs"\n'
        "---\n"
        "\n"
        "## 🔓 VULNERABILITIES & CVEs\n"
        "\n"
        "- Something happened. Patch now.\n"
    )


def patch_slack_ok(monkeypatch):
    monkeypatch.setattr(report.slack, "post", lambda text, channel, token: 1)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")


def test_mdx_disabled_never_generates(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    patch_slack_ok(monkeypatch)

    def boom(*a, **k):
        raise AssertionError("mdx.generate called with mdx disabled")

    monkeypatch.setattr(report.mdx, "generate", boom)
    assert report.run([], make_config(root=ROOT), conn) == 0


def test_mdx_enabled_publishes_and_records(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    patch_slack_ok(monkeypatch)
    monkeypatch.setattr(
        report.mdx, "generate", lambda text, config, date_iso: make_mdx(date_iso)
    )
    published = {}

    def fake_publish(content, filename, site_repo, ts):
        published.update(filename=filename, site_repo=site_repo)
        return site_repo / "content" / "digests" / filename

    monkeypatch.setattr(report.publish, "publish", fake_publish)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == 0
    assert published["filename"].endswith(".mdx")
    assert published["site_repo"] == (ROOT / "../site").resolve()
    run_row = store.latest_run(conn, "report")
    assert run_row["mdx_file"] == published["filename"]
    assert run_row["mdx_error"] is None


def test_mdx_failure_still_marks_reported_exit_4(conn, monkeypatch, capsys):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    patch_slack_ok(monkeypatch)

    def boom(text, config, date_iso):
        raise RuntimeError("model overloaded")

    monkeypatch.setattr(report.mdx, "generate", boom)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_MDX
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "reported" for r in rows)  # Slack succeeded
    assert "model overloaded" in store.latest_run(conn, "report")["mdx_error"]
    assert "MDX publish failure" in capsys.readouterr().err


def test_mdx_validation_failure_exit_4(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    patch_slack_ok(monkeypatch)
    monkeypatch.setattr(
        report.mdx, "generate", lambda text, config, date_iso: "not mdx at all"
    )
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_MDX
    assert "frontmatter" in store.latest_run(conn, "report")["mdx_error"]


def test_mdx_publish_error_exit_4(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    patch_slack_ok(monkeypatch)
    monkeypatch.setattr(
        report.mdx, "generate", lambda text, config, date_iso: make_mdx(date_iso)
    )

    def boom(*a, **k):
        raise report.publish.PublishError("git push failed")

    monkeypatch.setattr(report.publish, "publish", boom)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_MDX
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "reported" for r in rows)


def test_mdx_skipped_on_sentinel(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, synthesize.NO_RELEVANT_ITEMS)

    def boom(*a, **k):
        raise AssertionError("mdx must not run on a quiet period")

    monkeypatch.setattr(report.mdx, "generate", boom)
    assert report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn) == 0


def test_mdx_skipped_on_slack_failure(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    monkeypatch.setattr(
        report.slack, "post", lambda *a: (_ for _ in ()).throw(RuntimeError("down"))
    )

    def boom(*a, **k):
        raise AssertionError("mdx must not run when Slack failed")

    monkeypatch.setattr(report.mdx, "generate", boom)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_SLACK


def test_dry_run_prints_mdx_without_publishing(conn, monkeypatch, capsys):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    monkeypatch.setattr(
        report.mdx, "generate", lambda text, config, date_iso: make_mdx(date_iso)
    )

    def boom(*a, **k):
        raise AssertionError("publish must not run in dry-run")

    monkeypatch.setattr(report.publish, "publish", boom)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn, dry_run=True)
    assert code == 0
    out = capsys.readouterr().out
    assert "mdx (dry run, not published)" in out
    assert 'top_category: "Vulnerabilities & CVEs"' in out
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "pending" for r in rows)
    assert store.latest_run(conn, "report") is None


def test_dry_run_mdx_validation_failure_exit_4(conn, monkeypatch, capsys):
    seed(conn)
    patch_llm(monkeypatch, "the report")
    monkeypatch.setattr(
        report.mdx, "generate", lambda text, config, date_iso: "garbage"
    )
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn, dry_run=True)
    assert code == report.EXIT_MDX
    assert "frontmatter" in capsys.readouterr().err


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
    assert "Story 2" in captured["prompt"].user
    assert "Story 1" not in captured["prompt"].user
    assert "Story 2" not in captured["prompt"].system  # untrusted data stays out of system
    row = conn.execute(
        "SELECT disposition FROM items WHERE key = ?", (keys[0],)
    ).fetchone()
    assert row["disposition"] == "expired"
