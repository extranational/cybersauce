"""Report worker semantics: selection window, sentinel, failure -> retry,
and the v0.3 triage -> gate -> enrich -> assemble pipeline."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cybersauce import screen, store
from cybersauce.models import Config, EnrichmentConfig, Item
from cybersauce.pipeline import cve as cve_mod
from cybersauce.pipeline import enrich as enrich_mod
from cybersauce.pipeline import stories as stories_mod
from cybersauce.pipeline import synthesize
from cybersauce.pipeline import triage as triage_mod
from cybersauce.pipeline.policy import PolicyResult
from cybersauce.pipeline.triage import Cluster, TriageResult
from cybersauce.workers import report

from conftest import make_config, make_item

ROOT = Path(__file__).resolve().parents[1]

# A minimal assembled report that survives placeholder stripping (the header
# line is a section header; its body is real content).
REPORT = "🔐 *CyberSauce Intel*\nthe report"


@pytest.fixture(autouse=True)
def _default_pipeline(monkeypatch):
    """v0.3 pipeline defaults for the legacy flow tests: every item triages as
    a gate-clearing breaking story and enrichment falls back. Individual tests
    override as needed."""
    monkeypatch.setattr(
        triage_mod, "run_triage",
        lambda rows, index, config: {
            r["key"]: TriageResult(impact=9, cluster="story-" + r["key"], kind="breach")
            for r in rows
        },
    )
    monkeypatch.setattr(enrich_mod, "enrich_clusters",
                        lambda clusters, config, published=None, telemetry=None: {})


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
    patch_llm(monkeypatch, REPORT)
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
    patch_llm(monkeypatch, REPORT)

    def boom(text, channel, token):
        raise RuntimeError("Slack post failed: channel_not_found")

    monkeypatch.setattr(report.slack, "post", boom)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    code = report.run([], make_config(root=ROOT), conn)
    assert code == report.EXIT_SLACK
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "pending" for r in rows)  # retried next run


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
    patch_llm(monkeypatch, REPORT)
    code = report.run([], make_config(root=ROOT), conn, dry_run=True)
    assert code == 0
    assert "dry run" in capsys.readouterr().out
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "pending" for r in rows)
    assert store.latest_run(conn, "report") is None


def test_post_enrichment_backstop_suppresses_a_repost(conn, monkeypatch):
    """A drifted-label repost that the pre-enrichment label match misses is
    caught after enrichment by the chosen canonical URL's slug + a prior
    sighting: its rows are marked duplicate, it mints no new fingerprint, and it
    does not republish the month-old story — while an unrelated fresh story on
    the same run publishes normally."""
    from cybersauce.pipeline.enrich import Enrichment

    keys = seed(conn, 2)
    repost_key = keys[0]
    old_fp = "openai-huggingface-authorization-attack"
    store.upsert_story(conn, old_fp, "OpenAI Agents Breached Hugging Face Sandbox", [])
    store.record_sightings(conn, old_fp, [("https://openai.com/index/incident", "result")])

    def fake_triage(rows, index, config):
        return {
            r["key"]: TriageResult(
                impact=9, kind="breach",
                cluster="ai-agent-unsupervised-internet-access"
                if r["key"] == repost_key else "unrelated-fresh-story")
            for r in rows
        }

    monkeypatch.setattr(triage_mod, "run_triage", fake_triage)
    monkeypatch.setattr(enrich_mod, "enrich_clusters", lambda clusters, config, published=None, telemetry=None: {
        "ai-agent-unsupervised-internet-access": Enrichment(
            headline="OpenAI Agents Escaped Sandboxes and Reached the Public Internet",
            tldr="", bullets=[], best_coverage_url="https://wired.com/story/openai-agents",
            original_source_url="https://openai.com/index/hugging-face-model-evaluation-security-incident/"),
        "unrelated-fresh-story": Enrichment(
            headline="Acme discloses payroll breach", tldr="", bullets=[],
            best_coverage_url="https://example.com/acme", original_source_url=None),
    })
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)

    assert report.run([], make_config(root=ROOT), conn) == 0

    dispositions = {
        r["key"]: r["disposition"]
        for r in conn.execute("SELECT key, disposition FROM items")
    }
    assert dispositions[repost_key] == "duplicate"
    assert dispositions[keys[1]] == "reported"

    fingerprints = {r["fingerprint"]: r for r in store.story_index(conn)}
    assert "ai-agent-unsupervised-internet-access" not in fingerprints
    assert fingerprints[old_fp]["report_count"] == 1  # suppressed, not re-reported
    assert "unrelated-fresh-story" in fingerprints

    # The month-old story had no source of its own; the repost's found primary
    # backfills onto it as a one-line source instead of republishing the story.
    assert store.story_has_source(conn, old_fp) is True
    assert store.latest_run(conn, "report")["source_backfills"] == 1


MDX_CONFIG = {"enabled": True, "site_repo": "../site"}


def make_frontmatter(date_iso: str) -> str:
    return (
        "---\n"
        'title: "Critical RCE in WidgetServer"\n'
        'excerpt: "A critical RCE headlines this run."\n'
        f'date: "{date_iso}"\n'
        'top_category: "Vulnerabilities & CVEs"\n'
        "---"
    )


def patch_slack_ok(monkeypatch):
    monkeypatch.setattr(report.slack, "post", lambda text, channel, token: 1)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")


def test_mdx_disabled_never_generates(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)

    def boom(*a, **k):
        raise AssertionError("mdx.generate_frontmatter called with mdx disabled")

    monkeypatch.setattr(report.mdx, "generate_frontmatter", boom)
    assert report.run([], make_config(root=ROOT), conn) == 0


def test_mdx_enabled_publishes_and_records(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter",
        lambda text, config, date_iso: make_frontmatter(date_iso),
    )
    monkeypatch.setattr(
        report.mdx_body, "render_body",
        lambda text: "## 🔓 VULNERABILITIES & CVEs\n\n- Something happened. Patch now.",
    )
    published = {}

    def fake_publish(content, filename, site_repo, ts, content_dir=None, branch="main", **kwargs):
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
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)

    def boom(text, config, date_iso):
        raise RuntimeError("model overloaded")

    monkeypatch.setattr(report.mdx, "generate_frontmatter", boom)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_MDX
    rows = conn.execute("SELECT disposition FROM items").fetchall()
    assert all(r["disposition"] == "reported" for r in rows)  # Slack succeeded
    assert "model overloaded" in store.latest_run(conn, "report")["mdx_error"]
    assert "MDX publish failure" in capsys.readouterr().err


def test_mdx_validation_failure_exit_4(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter", lambda text, config, date_iso: "not mdx at all"
    )
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_MDX
    assert "frontmatter" in store.latest_run(conn, "report")["mdx_error"]


def test_mdx_publish_error_exit_4(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter",
        lambda text, config, date_iso: make_frontmatter(date_iso),
    )
    monkeypatch.setattr(
        report.mdx_body, "render_body",
        lambda text: "## 🔓 VULNERABILITIES & CVEs\n\n- Something happened. Patch now.",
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

    monkeypatch.setattr(report.mdx, "generate_frontmatter", boom)
    assert report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn) == 0


def test_mdx_skipped_on_slack_failure(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    monkeypatch.setattr(
        report.slack, "post", lambda *a: (_ for _ in ()).throw(RuntimeError("down"))
    )

    def boom(*a, **k):
        raise AssertionError("mdx must not run when Slack failed")

    monkeypatch.setattr(report.mdx, "generate_frontmatter", boom)
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_SLACK


def test_mdx_retries_frontmatter_once_on_validation_failure(conn, monkeypatch):
    # A malformed frontmatter (e.g. a dropped closing delimiter) is usually a
    # transient LLM slip; re-sampling clears it. Slack already posted, so the
    # site must still get the digest.
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)
    calls = []

    def flaky(text, config, date_iso):
        calls.append(1)
        if len(calls) == 1:
            return '---\ntitle: "x"\n'  # missing closing delimiter
        return make_frontmatter(date_iso)

    monkeypatch.setattr(report.mdx, "generate_frontmatter", flaky)
    monkeypatch.setattr(report.mdx_body, "render_body",
                        lambda text: "## 🔓 VULNERABILITIES & CVEs\n\n- Patch now.")
    monkeypatch.setattr(
        report.publish, "publish",
        lambda content, filename, site_repo, ts, content_dir=None, branch="main", **kwargs: site_repo / filename,
    )
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == 0
    assert len(calls) == 2
    assert store.latest_run(conn, "report")["mdx_error"] is None


def test_mdx_gives_up_after_one_retry_on_persistent_failure(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)
    calls = []
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter",
        lambda text, config, date_iso: calls.append(1) or '---\ntitle: "x"\n',
    )
    monkeypatch.setattr(report.mdx_body, "render_body", lambda text: "## H\n\n- body")
    code = report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn)
    assert code == report.EXIT_MDX
    assert len(calls) == 2  # one retry, then give up
    assert "closing frontmatter delimiter" in store.latest_run(conn, "report")["mdx_error"]


def test_mdx_build_rewrites_long_fallback_title(monkeypatch):
    date = "2026-11-12T20:01:00Z"
    long_title = "Maersk confirms breach of legacy system as WhiteArmor demands $5 million ransom"
    shorter = "Maersk confirms legacy system breach; WhiteArmor demands $5 million"
    front = make_frontmatter(date).replace("Critical RCE in WidgetServer", "CyberSauce Intel digest")
    monkeypatch.setattr(report.mdx, "generate_frontmatter", lambda *a: front)
    monkeypatch.setattr(report.mdx_body, "render_body", lambda text: "## Incidents\n\n- Full story")
    calls = []

    def rewrite(prompt, *a, **k):
        calls.append(prompt)
        assert long_title in prompt.user
        return '{"title": "' + shorter + '"}'

    monkeypatch.setattr(report.mdx, "synthesize", rewrite)
    content = report._build_mdx_content("no story blocks", make_config(), date, long_title)
    assert shorter in content
    assert "## Incidents\n\n- Full story" in content
    assert len(calls) == 1


def test_mdx_invalid_title_rewrite_cannot_publish(conn, monkeypatch):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    patch_slack_ok(monkeypatch)
    long_title = "Microsoft November 2026 Patch Tuesday fixes 1,094 flaws including exploited Outlook zero-day"
    monkeypatch.setattr(report.mdx, "generate_frontmatter", lambda text, config, date:
                        make_frontmatter(date).replace("Critical RCE in WidgetServer", long_title))
    monkeypatch.setattr(report.mdx_body, "render_body", lambda text: "## H\n\n- body")
    calls = []

    def clipped(*a, **k):
        calls.append(1)
        return '{"title": "Microsoft November 2026 Patch Tuesday fixes 1,094 flaws including"}'

    def must_not_publish(*a, **k):
        raise AssertionError("invalid title reached publication")

    monkeypatch.setattr(report.mdx, "synthesize", clipped)
    monkeypatch.setattr(report.publish, "publish", must_not_publish)
    assert report.run([], make_config(root=ROOT, mdx=MDX_CONFIG), conn) == 4
    assert len(calls) == report.MDX_MAX_ATTEMPTS
    assert "incomplete phrase" in store.latest_run(conn, "report")["mdx_error"]
    rows, _ = store.select_report_rows(conn, 24)
    assert rows == []  # Slack succeeded.


def test_mdx_retries_empty_title_rewrite(monkeypatch):
    date = "2026-11-12T20:01:00Z"
    long_title = "Microsoft November 2026 Patch Tuesday fixes 1,094 flaws including exploited Outlook zero-day"
    front = make_frontmatter(date).replace("Critical RCE in WidgetServer", long_title)
    monkeypatch.setattr(report.mdx, "generate_frontmatter", lambda *a: front)
    monkeypatch.setattr(report.mdx_body, "render_body", lambda text: "## H\n\n- body")
    calls = []

    def rewrite(*a, **k):
        calls.append(1)
        if len(calls) == 1:
            raise report.mdx.EmptyResponseError("reasoning exhausted token budget")
        return '{"title": "Microsoft patches exploited Outlook zero-day"}'

    monkeypatch.setattr(report.mdx, "synthesize", rewrite)
    content = report._build_mdx_content(REPORT, make_config(), date)
    assert "Microsoft patches exploited Outlook zero-day" in content
    assert len(calls) == 2


def test_cve_only_digest_titles_mdx_from_top_cve(pipeline_env, monkeypatch):
    # The CVE-only failure mode: no story block, LLM emits a generic title, and
    # the worker must recover it from the top CVE so the site still publishes.
    conn, config, posted = pipeline_env
    config.mdx = {"enabled": True, "site_repo": "../site"}
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {})
    k_cve = _add_vetted(conn, 1, "KEV: CVE-2026-1111 — Ivanti EPMM — Auth bypass",
                        "https://nvd.nist.gov/vuln/detail/CVE-2026-1111")
    _stub_triage(monkeypatch, {
        k_cve: TriageResult(impact=5, cluster="kev-cve", kind="cve",
                            cve_ids=["CVE-2026-1111"]),
    })
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter",
        lambda text, config_, date_iso: (
            "---\n"
            'title: "CyberSauce Intel — now"\n'
            'excerpt: "A quiet CVE roundup."\n'
            f'date: "{date_iso}"\n'
            'top_category: "Vulnerabilities & CVEs"\n'
            "---"
        ),
    )
    monkeypatch.setattr(report.mdx_body, "render_body",
                        lambda text: "## 🔓 VULNERABILITIES & CVEs\n\n- A CVE roundup.")
    published = {}
    monkeypatch.setattr(
        report.publish, "publish",
        lambda content, filename, site_repo, ts, content_dir=None, branch="main", **kwargs: published.setdefault("content", content),
    )
    assert report.run([], config, conn) == 0
    assert 'title: "Auth bypass"' in published["content"]


def test_dry_run_prints_mdx_without_publishing(conn, monkeypatch, capsys):
    seed(conn)
    patch_llm(monkeypatch, REPORT)
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter",
        lambda text, config, date_iso: make_frontmatter(date_iso),
    )
    monkeypatch.setattr(
        report.mdx_body, "render_body",
        lambda text: "## 🔓 VULNERABILITIES & CVEs\n\n- Something happened. Patch now.",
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
    patch_llm(monkeypatch, REPORT)
    monkeypatch.setattr(
        report.mdx, "generate_frontmatter", lambda text, config, date_iso: "garbage"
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


# --- v0.3 pipeline integration -----------------------------------------------


@pytest.fixture
def pipeline_env(tmp_path, monkeypatch):
    """conn + config + posted-text capture, with prompts copied into root,
    MDX disabled, enrichment stubbed to the fallback path."""
    repo_prompts = Path(__file__).resolve().parents[1] / "prompts"
    (tmp_path / "prompts").mkdir()
    for name in ("report.md", "triage.md", "enrich.md"):
        (tmp_path / "prompts" / name).write_text(
            (repo_prompts / name).read_text(encoding="utf-8"), encoding="utf-8"
        )
    config = Config(
        root=tmp_path, slack_channel="C1", model="m", base_url="u",
        lookback_hours=6, timezone="UTC", nitter_enabled=False, nitter_instances=[],
        triage={"enabled": True, "batch_size": 50},
        publishing={"publish_threshold": 7, "discard_threshold": 4},
        enrichment={"enabled": False},  # fallback rendering path
        mdx={},
        screen={"enabled": False},
    )
    conn = store.connect(tmp_path)
    posted: list[str] = []
    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-test")
    monkeypatch.setattr(report.slack, "post",
                        lambda text, channel, token: posted.append(text) or 1)
    # Assembly LLM: echo the story blocks/one-liners back under one section,
    # so posted text assertions see exactly what the worker rendered.
    def fake_assemble(prompt, config_, model=None, max_tokens=3000):
        return "🔐 *CyberSauce Intel — now*\n🚨 *ACTIVE EXPLOITATION*\n" + prompt.user
    monkeypatch.setattr(report, "synthesize", fake_assemble)
    yield conn, config, posted
    conn.close()


def _add_vetted(conn, n, title, link):
    [key] = store.insert_raw_items(conn, [Item(
        source=f"Feed{n}", title=title, link=link, summary="s", raw_html="",
        published=None)])
    with conn:
        conn.execute("UPDATE items SET status='vetted' WHERE key=?", (key,))
    return key


def _stub_triage(monkeypatch, verdicts: dict[str, TriageResult]):
    monkeypatch.setattr(
        triage_mod, "run_triage",
        lambda rows, index, config: {r["key"]: verdicts[r["key"]] for r in rows},
    )


def test_every_run_posts_breaking_blocks_and_midtier_one_liners(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    k_hot = _add_vetted(conn, 1, "Ivanti exploited", "https://x.test/hot")
    k_mid = _add_vetted(conn, 2, "Minor advisory", "https://x.test/mid")
    _stub_triage(monkeypatch, {
        k_hot: TriageResult(impact=9, cluster="ivanti", kind="exploit-activity"),
        k_mid: TriageResult(impact=5, cluster="minor", kind="advisory"),
    })
    assert report.run([], config, conn) == 0
    assert "Ivanti exploited" in posted[0]         # breaking story block
    assert "*minor*" in posted[0]                  # mid-tier one-liner, same post
    dispo = {r["key"]: r["disposition"] for r in conn.execute("SELECT key, disposition FROM items")}
    assert dispo[k_hot] == "reported" and dispo[k_mid] == "reported"


def test_low_impact_discarded_never_posts(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    k = _add_vetted(conn, 1, "Obscure CMS XSS writeup", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(impact=2, cluster="obscure", kind="research")})
    assert report.run([], config, conn) == 0
    assert posted == []
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "low_impact"


def test_duplicate_suppressed(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    k = _add_vetted(conn, 1, "Old story again", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="old-story", kind="breach", duplicate_of="fp-old")})
    assert report.run([], config, conn) == 0
    assert posted == []
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "duplicate"


def _publish_story(conn, label, cve_ids=()):
    """Record a story as already published, as a prior successful run would."""
    stories_mod.record_published(conn, [Cluster(
        label=label, impact=9, kind="breach", cve_ids=list(cve_ids), keys=[], rows=[])])


def _age_story(conn, fingerprint, hours, report_count=None):
    """Backdate a published story so the update cooldown has elapsed."""
    when = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    with conn:
        if report_count is None:
            conn.execute("UPDATE stories SET last_updated=? WHERE fingerprint=?",
                         (when, fingerprint))
        else:
            conn.execute(
                "UPDATE stories SET last_updated=?, report_count=? WHERE fingerprint=?",
                (when, report_count, fingerprint))


def test_reworded_label_suppressed_as_re_coverage(pipeline_env, monkeypatch):
    """Real case: the same story republished 5 days later with words reordered."""
    conn, config, posted = pipeline_env
    _publish_story(conn, "anubis-ransomware-coca-cola-fairlife-attack")
    k = _add_vetted(conn, 1, "Anubis hits Coca-Cola bottler", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="anubis-coca-cola-fairlife-ransomware-attack", kind="breach")})
    assert report.run([], config, conn) == 0
    assert posted == []
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "duplicate"


def test_material_update_is_suppressed_inside_the_cooldown(pipeline_env, monkeypatch):
    """The Metabase case: one story, five digests in three days, every repeat
    waved through by material_update. An update is worth at most one extra
    appearance a week later, so a same-day one is still re-coverage."""
    conn, config, posted = pipeline_env
    _publish_story(conn, "hermes-ai-agent-thai-finance-ministry")
    k = _add_vetted(conn, 1, "Thai ministry breach widens", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="hermes-ai-agent-thai-finance-ministry-attack", kind="breach",
        duplicate_of="hermes-ai-agent-thai-finance-ministry", material_update=True,
        update_reason="scope grew")})
    assert report.run([], config, conn) == 0
    assert "Thai ministry breach widens" not in "".join(posted)
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "duplicate"


def test_material_update_publishes_once_past_the_cooldown(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    _publish_story(conn, "hermes-ai-agent-thai-finance-ministry")
    _age_story(conn, "hermes-ai-agent-thai-finance-ministry", hours=169)
    k = _add_vetted(conn, 1, "Thai ministry breach widens", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="hermes-ai-agent-thai-finance-ministry-attack", kind="breach",
        duplicate_of="hermes-ai-agent-thai-finance-ministry", material_update=True,
        update_reason="scope grew")})
    assert report.run([], config, conn) == 0
    assert "Thai ministry breach widens" in posted[0]
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "reported"


def test_second_material_update_is_refused_by_the_report_cap(pipeline_env, monkeypatch):
    """report_count 2 means the story has already had its one update."""
    conn, config, posted = pipeline_env
    _publish_story(conn, "hermes-ai-agent-thai-finance-ministry")
    _age_story(conn, "hermes-ai-agent-thai-finance-ministry", hours=400, report_count=2)
    k = _add_vetted(conn, 1, "Thai ministry breach widens again", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="hermes-ai-agent-thai-finance-ministry-attack", kind="breach",
        duplicate_of="hermes-ai-agent-thai-finance-ministry", material_update=True,
        update_reason="scope grew again")})
    assert report.run([], config, conn) == 0
    assert "Thai ministry breach widens again" not in "".join(posted)


def test_re_coverage_does_not_mint_an_alias_story(pipeline_env, monkeypatch):
    """A drifted label publishing as an update must land on the original row,
    not create a second one that splits the story's history."""
    conn, config, _ = pipeline_env
    _publish_story(conn, "suisun-city-911-malware")
    _age_story(conn, "suisun-city-911-malware", hours=169)
    k = _add_vetted(conn, 1, "Suisun City says 911 restored", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=8, cluster="suisun-city-cyberattack", kind="breach",
        duplicate_of="suisun-city-911-malware", material_update=True,
        update_reason="service restored")})
    assert report.run([], config, conn) == 0
    rows = store.story_index(conn)
    assert [r["fingerprint"] for r in rows] == ["suisun-city-911-malware"]
    assert rows[0]["report_count"] == 2


def test_unrelated_story_not_suppressed(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    _publish_story(conn, "anubis-ransomware-coca-cola-fairlife-attack")
    k = _add_vetted(conn, 1, "Okta SCIM token leak", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="okta-scim-token-leak", kind="breach")})
    assert report.run([], config, conn) == 0
    assert "Okta SCIM token leak" in posted[0]


def test_distinct_cve_in_same_product_not_suppressed(pipeline_env, monkeypatch):
    """A second, genuinely different vuln in the same product must still post."""
    conn, config, posted = pipeline_env
    _publish_story(conn, "kibana-missing-authorization-info-disclosure",
                   ["CVE-2026-63143"])
    k = _add_vetted(conn, 1, "Kibana authz flaw", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="kibana-missing-authorization-info-disclosure",
        kind="advisory", cve_ids=["CVE-2026-63262"])})
    assert report.run([], config, conn) == 0
    assert "Kibana authz flaw" in posted[0]


def test_every_run_posts_cve_roundup_section(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {})
    k_mid = _add_vetted(conn, 1, "Notable research", "https://x.test/mid")
    k_cve = _add_vetted(conn, 2, "KEV: CVE-2026-1111 — Ivanti EPMM — Auth bypass",
                        "https://nvd.nist.gov/vuln/detail/CVE-2026-1111")
    _stub_triage(monkeypatch, {
        k_mid: TriageResult(impact=5, cluster="research-story", kind="research"),
        k_cve: TriageResult(impact=5, cluster="kev-cve", kind="cve",
                             cve_ids=["CVE-2026-1111"]),
    })
    assert report.run([], config, conn) == 0
    assert "research-story" in posted[0]          # mid-tier one-liner present
    assert "CVE-2026-1111" in posted[0]           # CVE roundup line present
    dispo = {r["key"]: r["disposition"] for r in conn.execute("SELECT key, disposition FROM items")}
    assert dispo[k_mid] == "reported" and dispo[k_cve] == "reported"


def test_midtier_cve_never_enriched_breaking_cve_not_in_roundup(pipeline_env, monkeypatch):
    """Mid-tier CVE records go only to the code-built roundup (never enriched
    into story blocks); a breaking-tier CVE cluster gets a block and stays out
    of the roundup to avoid a duplicate entry."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {})
    enriched_with = []
    monkeypatch.setattr(
        enrich_mod, "enrich_clusters",
        lambda clusters, config_, published=None, telemetry=None: enriched_with.extend(clusters) or {},
    )
    k_hot = _add_vetted(conn, 1, "KEV: CVE-2026-2222 — Acme VPN — RCE", "https://x.test/hot")
    k_mid = _add_vetted(conn, 2, "KEV: CVE-2026-1111 — Ivanti EPMM — Auth bypass",
                        "https://x.test/mid")
    _stub_triage(monkeypatch, {
        k_hot: TriageResult(impact=9, cluster="acme-vpn-rce", kind="cve",
                            cve_ids=["CVE-2026-2222"]),
        k_mid: TriageResult(impact=5, cluster="ivanti-kev", kind="cve",
                            cve_ids=["CVE-2026-1111"]),
    })
    assert report.run([], config, conn) == 0
    assert [c.label for c in enriched_with] == ["acme-vpn-rce"]   # midtier cve skipped
    roundup = posted[0].split("CVE ROUNDUP")[1]
    assert "CVE-2026-1111" in roundup
    assert "CVE-2026-2222" not in roundup                          # block only


def test_all_placeholder_report_becomes_quiet(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    k = _add_vetted(conn, 1, "Real story", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(impact=9, cluster="real", kind="breach")})
    monkeypatch.setattr(
        report, "synthesize",
        lambda *a, **k2: "🔐 *CyberSauce Intel — now*\n📰 *UNDER-REPORTED*\nNothing to report.",
    )
    assert report.run([], config, conn) == 0
    assert posted == []


def test_published_url_not_relinked_across_runs(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    store.record_story_links(conn, "fp-old", [
        ("https://www.securityweek.com/wp2shell-exploited/", "coverage")])
    captured = {}

    def fake_enrich_clusters(clusters, cfg, published=None, telemetry=None):
        captured["published"] = published
        return {}

    monkeypatch.setattr(enrich_mod, "enrich_clusters", fake_enrich_clusters)
    k = _add_vetted(conn, 1, "WP2Shell exploited", "https://x.test/a")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="wp2shell-followup", kind="exploit-activity")})
    assert report.run([], config, conn) == 0
    assert "https://www.securityweek.com/wp2shell-exploited" in captured["published"]


def _enable_enrichment(config):
    config.enrichment = EnrichmentConfig(max_fetches_per_story=1)
    return config


def test_suppressed_outlet_backfills_missing_source(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    _enable_enrichment(config)
    _publish_story(conn, "wp2shell-wordpress-preauth-rce")
    fp = stories_mod.fingerprint("wp2shell-wordpress-preauth-rce", [])
    store.record_story_links(conn, fp, [("https://outlet.test/a", "coverage")])

    def fake_enrich_cluster(cluster, cfg, client, published=None, telemetry=None):
        return enrich_mod.Enrichment(
            headline="WP2Shell exploited", tldr="t", bullets=[],
            best_coverage_url="https://other.test/b",
            original_source_url="https://vendor.test/advisory")

    monkeypatch.setattr(enrich_mod, "enrich_cluster", fake_enrich_cluster)
    k = _add_vetted(conn, 1, "WP2Shell coverage", "https://other.test/b")
    k2 = _add_vetted(conn, 2, "Unrelated breach", "https://x.test/new")
    _stub_triage(monkeypatch, {
        k: TriageResult(impact=9, cluster="wp2shell-wordpress-preauth-rce",
                        kind="exploit-activity"),
        k2: TriageResult(impact=9, cluster="unrelated-breach", kind="breach")})
    assert report.run([], config, conn) == 0
    assert "Source for" in posted[0]
    assert "https://vendor.test/advisory" in posted[0]
    assert store.story_has_source(conn, fp) is True


def test_no_backfill_when_story_already_has_source(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    _enable_enrichment(config)
    _publish_story(conn, "wp2shell-wordpress-preauth-rce")
    fp = stories_mod.fingerprint("wp2shell-wordpress-preauth-rce", [])
    store.record_story_links(conn, fp, [
        ("https://outlet.test/a", "coverage"),
        ("https://vendor.test/advisory", "original")])

    def boom(*a, **k):
        raise AssertionError("enrich_cluster must not run for a sourced story")

    monkeypatch.setattr(enrich_mod, "enrich_cluster", boom)
    k = _add_vetted(conn, 1, "WP2Shell coverage", "https://other.test/b")
    k2 = _add_vetted(conn, 2, "Unrelated breach", "https://x.test/new")
    _stub_triage(monkeypatch, {
        k: TriageResult(impact=9, cluster="wp2shell-wordpress-preauth-rce",
                        kind="exploit-activity"),
        k2: TriageResult(impact=9, cluster="unrelated-breach", kind="breach")})
    assert report.run([], config, conn) == 0
    assert "Source for" not in posted[0]


def test_run_summary_counts_source_coverage(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env

    def fake_enrich_clusters(clusters, cfg, published=None, telemetry=None):
        return {c.label: enrich_mod.Enrichment(
            headline="h", tldr="t", bullets=[],
            best_coverage_url="https://outlet.test/a",
            original_source_url=("https://vendor.test/adv" if c.label == "with" else None))
            for c in clusters}

    monkeypatch.setattr(enrich_mod, "enrich_clusters", fake_enrich_clusters)
    k1 = _add_vetted(conn, 1, "Story with source", "https://x.test/1")
    k2 = _add_vetted(conn, 2, "Story without source", "https://x.test/2")
    _stub_triage(monkeypatch, {
        k1: TriageResult(impact=9, cluster="with", kind="breach"),
        k2: TriageResult(impact=9, cluster="without", kind="breach")})
    assert report.run([], config, conn) == 0
    summary = store.latest_run(conn, "report")
    assert summary["stories_with_source"] == 1
    assert summary["stories_without_source"] == 1


def test_run_summary_counts_fetch_failures(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env

    def fake_enrich_clusters(clusters, cfg, published=None, telemetry=None):
        telemetry.record_fetch_failure("darkreading.com")
        telemetry.record_fetch_failure("darkreading.com")
        return {}

    monkeypatch.setattr(enrich_mod, "enrich_clusters", fake_enrich_clusters)
    k = _add_vetted(conn, 1, "Blocked outlet story", "https://x.test/1")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="blocked", kind="breach")})
    assert report.run([], config, conn) == 0
    assert store.latest_run(conn, "report")["fetch_failures"] == {"darkreading.com": 2}


def test_fetch_readable_records_failure_host(tmp_path):
    tel = enrich_mod.EnrichTelemetry()
    import httpx as _httpx
    client = _httpx.Client(transport=_httpx.MockTransport(
        lambda r: _httpx.Response(403)))
    cfg = Config(root=tmp_path, slack_channel="C", model="m", base_url="u",
                 lookback_hours=6, timezone="UTC", nitter_enabled=False,
                 nitter_instances=[], screen={"enabled": False})
    assert enrich_mod.fetch_readable(
        "https://www.darkreading.com/a/b", client, cfg, telemetry=tel) is None
    assert tel.fetch_failures == {"darkreading.com": 1}


def test_below_floor_cve_is_not_published_and_gets_a_disposition(pipeline_env, monkeypatch):
    """The floor must both suppress the row and record why, or the row stays
    'pending' and is re-judged every run for 48h.

    A separate breaking story is included so the digest actually renders and
    posts something: on its own, the below-floor CVE would take the
    "nothing cleared the publish bar" early return, leaving `posted` empty
    and making an "absent from posted" assertion vacuously true. With the
    breaking story forcing a real post, the assertion actually proves the
    CVE id was excluded from the rendered output."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-1111": cve_mod.CveInfo("CVE-2026-1111", 3.1, "Acme", "Widget")})
    k = _add_vetted(conn, 1, "CVE-2026-1111: minor issue",
                    "https://cve.threatint.com/CVE/CVE-2026-1111")
    k_hot = _add_vetted(conn, 2, "Ivanti exploited", "https://x.test/hot")
    _stub_triage(monkeypatch, {
        k: TriageResult(impact=5, cluster="minor-issue", kind="cve",
                        cve_ids=["CVE-2026-1111"]),
        k_hot: TriageResult(impact=9, cluster="ivanti", kind="exploit-activity"),
    })
    assert report.run([], config, conn) == 0
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "below_floor"
    assert posted                                    # digest actually rendered
    assert all("CVE-2026-1111" not in p for p in posted)


def test_unscored_cve_is_held_as_pending(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {})
    k = _add_vetted(conn, 1, "CVE-2026-2222: unknown severity",
                    "https://cve.threatint.com/CVE/CVE-2026-2222")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=5, cluster="unknown-sev", kind="cve", cve_ids=["CVE-2026-2222"])})
    assert report.run([], config, conn) == 0
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "pending"


def test_above_floor_cve_publishes_and_is_marked_reported(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-3333": cve_mod.CveInfo("CVE-2026-3333", 8.2, "Acme", "Widget")})
    k = _add_vetted(conn, 1, "CVE-2026-3333: serious flaw",
                    "https://cve.threatint.com/CVE/CVE-2026-3333")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=5, cluster="serious-flaw", kind="cve", cve_ids=["CVE-2026-3333"])})
    assert report.run([], config, conn) == 0
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "reported"
    assert "CVE-2026-3333" in posted[0]


def test_discard_band_cve_is_not_republished_as_reported(pipeline_env, monkeypatch):
    """The original defect: discard rows were marked low_impact, then
    mark_reported overwrote it because cve_rows ignored verdict.discard.
    The CVSS score is deliberately high to prove the discard verdict wins."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-4444": cve_mod.CveInfo("CVE-2026-4444", 9.9, "Acme", "Widget")})
    k = _add_vetted(conn, 1, "CVE-2026-4444: trivial",
                    "https://cve.threatint.com/CVE/CVE-2026-4444")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=2, cluster="trivial-thing", kind="cve", cve_ids=["CVE-2026-4444"])})
    assert report.run([], config, conn) == 0
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "low_impact"


def test_duplicate_cve_is_not_republished_as_reported(pipeline_env, monkeypatch):
    """Sibling of the discard case: a kind='cve' row whose cluster is flagged
    as a duplicate is marked 'duplicate' by set_disposition, but cve_rows
    used to only exclude breaking/discard keys, so the row still flowed into
    the roundup and mark_reported overwrote 'duplicate' with 'reported'. The
    CVSS score is deliberately high to prove the duplicate verdict wins, not
    the floor."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-5555": cve_mod.CveInfo("CVE-2026-5555", 9.5, "Acme", "Widget")})
    k = _add_vetted(conn, 1, "CVE-2026-5555: old story again",
                    "https://cve.threatint.com/CVE/CVE-2026-5555")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=9, cluster="old-cve-story", kind="cve", cve_ids=["CVE-2026-5555"],
        duplicate_of="fp-old")})
    assert report.run([], config, conn) == 0
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k,)).fetchone()
    assert row["disposition"] == "duplicate"
    assert all("CVE-2026-5555" not in p for p in posted)


def test_run_summary_reports_floor_counters(pipeline_env, monkeypatch):
    import json
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {})
    k = _add_vetted(conn, 1, "CVE-2026-2222: unknown severity",
                    "https://cve.threatint.com/CVE/CVE-2026-2222")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=5, cluster="unknown-sev", kind="cve", cve_ids=["CVE-2026-2222"])})
    assert report.run([], config, conn) == 0
    summary = json.loads(conn.execute(
        "SELECT summary FROM runs WHERE kind='report' ORDER BY id DESC LIMIT 1"
    ).fetchone()["summary"])
    assert summary["cve_held_unscored"] == 1
    assert summary["cve_below_floor"] == 0
    assert "cve_expired_unscored" in summary


def test_mixed_cluster_top_cve_research_row_gets_reported(pipeline_env, monkeypatch):
    """A mid-tier cluster whose top (highest-impact) row is kind='cve' also
    holds a kind='research' row sharing the same cluster label. The cluster
    is excluded from renderable/publish_list rendering because its kind is
    'cve', but the research row must still get a disposition -- it must not
    be left 'pending' to silently re-triage every run.

    An unrelated breaking story is included so the run has renderable content
    and reaches the main path instead of the early quiet-period return --
    otherwise nothing would be marked at all and the research row's
    disposition couldn't be checked."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {})
    k_cve = _add_vetted(conn, 1, "CVE-2026-9001: mixed cluster top", "https://x.test/cve")
    k_research = _add_vetted(conn, 2, "Related research note", "https://x.test/research")
    k_other = _add_vetted(conn, 3, "Unrelated breaking story", "https://x.test/other")
    _stub_triage(monkeypatch, {
        k_cve: TriageResult(impact=6, cluster="mixed-cluster", kind="cve",
                            cve_ids=["CVE-2026-9001"]),
        k_research: TriageResult(impact=4, cluster="mixed-cluster", kind="research"),
        k_other: TriageResult(impact=9, cluster="other-story", kind="breach"),
    })
    assert report.run([], config, conn) == 0
    dispo = {r["key"]: r["disposition"] for r in conn.execute("SELECT key, disposition FROM items")}
    assert dispo[k_research] == "reported"
    assert dispo[k_research] != "pending"


def test_mixed_cluster_top_non_cve_below_floor_cve_row_stays_below_floor(pipeline_env, monkeypatch):
    """Mirror case: a mid-tier cluster whose top row is NOT kind='cve' also
    holds a below-floor kind='cve' row sharing the same cluster label. The
    cluster (kind != 'cve') is renderable/published, but the CVE row's own
    disposition must come from the floor gate, not from mark_reported riding
    along via the cluster's publish_list membership."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-9002": cve_mod.CveInfo("CVE-2026-9002", 3.0, "Acme", "Widget")})
    k_top = _add_vetted(conn, 1, "Advisory headline", "https://x.test/top")
    k_cve = _add_vetted(conn, 2, "CVE-2026-9002: minor issue", "https://x.test/cve")
    _stub_triage(monkeypatch, {
        k_top: TriageResult(impact=6, cluster="mirror-cluster", kind="advisory"),
        k_cve: TriageResult(impact=4, cluster="mirror-cluster", kind="cve",
                            cve_ids=["CVE-2026-9002"]),
    })
    assert report.run([], config, conn) == 0
    row = conn.execute("SELECT disposition FROM items WHERE key=?", (k_cve,)).fetchone()
    assert row["disposition"] == "below_floor"


def test_midtier_cve_cluster_fully_published_is_recorded_in_story_memory(pipeline_env, monkeypatch):
    """A mid-tier kind='cve' cluster whose rows all clear the floor must be
    fingerprinted into story memory, or cross-run duplicate suppression and
    story_links silently stop covering it."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-7001": cve_mod.CveInfo("CVE-2026-7001", 9.8, "Acme", "Widget"),
        "CVE-2026-7002": cve_mod.CveInfo("CVE-2026-7002", 8.5, "Acme", "Gadget"),
    })
    k1 = _add_vetted(conn, 1, "CVE-2026-7001: twin flaw one", "https://x.test/7001")
    k2 = _add_vetted(conn, 2, "CVE-2026-7002: twin flaw two", "https://x.test/7002")
    _stub_triage(monkeypatch, {
        k1: TriageResult(impact=5, cluster="twin-cve-cluster", kind="cve",
                         cve_ids=["CVE-2026-7001"]),
        k2: TriageResult(impact=5, cluster="twin-cve-cluster", kind="cve",
                         cve_ids=["CVE-2026-7002"]),
    })
    assert report.run([], config, conn) == 0
    fp = stories_mod.fingerprint(
        "twin-cve-cluster", ["CVE-2026-7001", "CVE-2026-7002"])
    row = conn.execute(
        "SELECT * FROM stories WHERE fingerprint=?", (fp,)).fetchone()
    assert row is not None


def test_midtier_cve_cluster_partly_held_is_not_recorded_and_stays_pending(
    pipeline_env, monkeypatch,
):
    """Sibling of the above: a mixed mid-tier kind='cve' cluster with one
    publishing row and one held (unscored) row must NOT be recorded in story
    memory. record_published fingerprints cluster.cve_ids, the union across
    the whole cluster, so recording it here would fingerprint the held row's
    CVE id too -- the held row would then look like duplicate re-coverage of
    its own cluster on the very next run and get suppressed forever, even
    once NVD finally scores it. Proves that: after a second run, the held
    row is still 'pending', never 'duplicate'."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-8001": cve_mod.CveInfo("CVE-2026-8001", 9.8, "Acme", "Widget"),
    })
    k1 = _add_vetted(conn, 1, "CVE-2026-8001: publishes now", "https://x.test/8001")
    k2 = _add_vetted(conn, 2, "CVE-2026-8002: unscored still", "https://x.test/8002")
    k_other = _add_vetted(conn, 3, "Unrelated breaking story", "https://x.test/other")
    _stub_triage(monkeypatch, {
        k1: TriageResult(impact=5, cluster="mixed-hold-cluster", kind="cve",
                         cve_ids=["CVE-2026-8001"]),
        k2: TriageResult(impact=5, cluster="mixed-hold-cluster", kind="cve",
                         cve_ids=["CVE-2026-8002"]),
        k_other: TriageResult(impact=9, cluster="other-story", kind="breach"),
    })
    assert report.run([], config, conn) == 0
    dispo = {r["key"]: r["disposition"] for r in conn.execute("SELECT key, disposition FROM items")}
    assert dispo[k1] == "reported"
    assert dispo[k2] == "pending"                    # held, not dropped

    fp = stories_mod.fingerprint(
        "mixed-hold-cluster", ["CVE-2026-8001", "CVE-2026-8002"])
    row = conn.execute(
        "SELECT * FROM stories WHERE fingerprint=?", (fp,)).fetchone()
    assert row is None                                # not recorded while mixed

    # Second run: k2 comes back pending, still unscored. It must not be
    # flagged as duplicate re-coverage of a story that was never actually
    # published.
    assert report.run([], config, conn) == 0
    row2 = conn.execute(
        "SELECT disposition FROM items WHERE key=?", (k2,)).fetchone()
    assert row2["disposition"] == "pending"
    assert row2["disposition"] != "duplicate"


def test_run_summary_cve_published_count_on_main_path(pipeline_env, monkeypatch):
    """Every existing floor test that inspects the run summary exits through
    the early quiet-period return (no renderable clusters, no publishable
    CVE), so cve_published has never been exercised on the main summary-build
    path. An above-floor CVE with no other content clears floor_verdict.publish_keys,
    which is enough on its own to skip that early return."""
    conn, config, posted = pipeline_env
    monkeypatch.setattr(cve_mod, "lookup", lambda *a, **k2: {
        "CVE-2026-9003": cve_mod.CveInfo("CVE-2026-9003", 8.5, "Acme", "Widget")})
    k = _add_vetted(conn, 1, "CVE-2026-9003: serious flaw",
                    "https://cve.threatint.com/CVE/CVE-2026-9003")
    _stub_triage(monkeypatch, {k: TriageResult(
        impact=5, cluster="serious-flaw2", kind="cve", cve_ids=["CVE-2026-9003"])})
    assert report.run([], config, conn) == 0
    summary = store.latest_run(conn, "report")
    assert summary["cve_published"] == 1


def test_sanitized_title_is_used_by_the_run_that_computes_it(pipeline_env, monkeypatch):
    """The clean title was written to the database but never applied to the
    in-memory rows, so triage, clustering and the digest all still saw the
    placeholder for the rest of the run."""
    conn, config, posted = pipeline_env
    k = _add_vetted(conn, 1, "No Title", "https://mastodon.social/@x/1")
    with conn:
        conn.execute("UPDATE items SET summary=? WHERE key=?",
                     ("Samsung bans smart TV apps that hijack owner connections. More.", k))
    seen: dict[str, str] = {}

    def capture(rows, index, config_):
        seen.update({r["key"]: r["title"] for r in rows})
        return {r["key"]: TriageResult(impact=9, cluster="samsung-tv-apps",
                                       kind="breach") for r in rows}

    monkeypatch.setattr(triage_mod, "run_triage", capture)
    assert report.run([], config, conn) == 0
    assert seen[k] == "Samsung bans smart TV apps that hijack owner connections."
    assert "No Title" not in "".join(posted)


def test_run_summary_records_enrichment_screen_drops(conn):
    """A dropped page must reach both the verdict log and the run summary."""
    from cybersauce.workers import report

    tel = enrich_mod.EnrichTelemetry()
    tel.screen_drops.append(
        {
            "url": "https://evil.example/a",
            "kind": "enrichment_page",
            "score": 3.5,
            "signals": [{"name": "injection_phrase", "severity": "soft",
                         "weight": 2.0, "excerpt": "ignore"}],
        }
    )
    summary = report.record_enrichment_drops(conn, tel)
    assert summary == 1
    row = store.screen_verdict_for(conn, "enrich_material", "https://evil.example/a")
    assert row is not None and row["verdict"] == "quarantined"


def test_load_rows_sanitizes_and_persists_titles(conn):
    keys = store.insert_raw_items(conn, [make_item(
        1, title="https://x.test/1", summary="First sentence here. More text."
    )])
    screen.screen_items(conn, keys, make_config())
    rows, expired = report._load_rows(
        conn, make_config(), datetime.now(timezone.utc), dry_run=False
    )
    assert expired == 0
    assert rows[0]["title"] == "First sentence here."
    stored = conn.execute(
        "SELECT title FROM items WHERE key = ?", (keys[0],)
    ).fetchone()
    assert stored["title"] == "First sentence here."


def test_triage_rows_rehydrates_persisted_triage_without_llm(conn, monkeypatch):
    keys = seed(conn, 1)
    store.set_triage(conn, keys[0], 8, ["CVE-2026-1111"], "some-story", "cve", "{}")
    rows, _ = report._load_rows(
        conn, make_config(), datetime.now(timezone.utc), dry_run=True
    )
    monkeypatch.setattr(
        triage_mod, "run_triage",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("LLM must not run")),
    )
    results = report._triage_rows(conn, rows, [], make_config(), dry_run=True)
    r = results[keys[0]]
    assert (r.impact, r.cve_ids, r.cluster, r.kind) == (
        8, ["CVE-2026-1111"], "some-story", "cve"
    )


def _story_row(fp, headline, last_updated="2026-08-20T00:00:00+00:00",
               report_count=1, cve_ids="[]"):
    return {"fingerprint": fp, "headline": headline, "cve_ids": cve_ids,
            "last_updated": last_updated, "report_count": report_count,
            "first_reported": last_updated}


def test_mark_recoverage_flags_republished_story():
    c = Cluster(label="acme-widget-breach", impact=9, kind="breach",
                cve_ids=[], keys=["k1"], rows=[])
    story_rows = [_story_row("acme-widget-breach", "Acme widget breach")]
    cfg = make_config()
    matched = report._mark_recoverage(
        [c], story_rows, report._thresholds(cfg),
        {r["fingerprint"]: r for r in story_rows}, cfg,
        datetime.now(timezone.utc),
    )
    assert matched == {"acme-widget-breach": "acme-widget-breach"}
    assert c.is_duplicate is True


def test_mark_recoverage_downgrades_update_over_report_cap():
    c = Cluster(label="acme-widget-breach", impact=9, kind="breach",
                cve_ids=[], keys=["k1"], rows=[], is_update=True)
    story_rows = [_story_row("acme-widget-breach", "Acme widget breach",
                             report_count=2)]
    cfg = make_config()
    report._mark_recoverage(
        [c], story_rows, report._thresholds(cfg),
        {r["fingerprint"]: r for r in story_rows}, cfg,
        datetime.now(timezone.utc),
    )
    assert c.is_update is False  # budget exhausted: suppressed, not updated


def test_select_cve_rows_excludes_breaking_discard_duplicate():
    rows = [{"key": k} for k in ("a", "b", "c", "d", "e")]
    results = {k: TriageResult(impact=5, kind="cve") for k in ("a", "b", "c", "d")}
    results["e"] = TriageResult(impact=5, kind="breach")
    mk = lambda key: Cluster(label=key, impact=5, kind="cve", cve_ids=[],
                             keys=[key], rows=[])
    verdict = PolicyResult(
        breaking=[mk("b")], discard=[mk("c")], duplicates=[mk("d")]
    )
    picked = report._select_cve_rows(rows, results, verdict)
    assert [r["key"] for r in picked] == ["a"]  # e: not cve; b/c/d: excluded


def test_published_keys_excludes_cve_rows_and_recovered():
    publish_list = [
        Cluster(label="x", impact=8, kind="breach", cve_ids=[],
                keys=["p1", "p2", "cve1"], rows=[]),
    ]
    cve_rows = [{"key": "cve1"}]
    floor = cve_mod.FloorVerdict(publish_keys=["cve1"])
    keys = report._published_keys(publish_list, cve_rows, {"p2"}, floor)
    assert keys == ["p1", "cve1"]  # p2 recovered; cve1 only via the floor


def test_build_cve_stage_floor_disabled_publishes_all(conn, monkeypatch):
    monkeypatch.setattr(cve_mod, "lookup",
                        lambda conn, ids, config, client, now=None: {})
    rows = [{"key": "k1", "title": "CVE-2026-1111: thing", "link": ""}]
    results = {"k1": TriageResult(impact=5, kind="cve",
                                  cve_ids=["CVE-2026-1111"])}
    config = make_config(enrichment={"nvd_enabled": False})
    stage = report._build_cve_stage(
        conn, rows, results, PolicyResult(), config,
        datetime.now(timezone.utc),
    )
    assert stage.floor_verdict.publish_keys == ["k1"]
    assert stage.floor_verdict.hold_keys == []
    assert "CVE-2026-1111" in stage.roundup


def _split_env(monkeypatch, conn, sourced: set[str]):
    """Two clusters, one carrying CVE ids; `sourced` names those given a source."""
    def fake_enrich_clusters(clusters, cfg, published=None, telemetry=None):
        return {c.label: enrich_mod.Enrichment(
            headline="h", tldr="t", bullets=[],
            best_coverage_url="https://outlet.test/a",
            original_source_url=("https://vendor.test/adv"
                                 if c.label in sourced else None))
            for c in clusters}

    monkeypatch.setattr(enrich_mod, "enrich_clusters", fake_enrich_clusters)
    k1 = _add_vetted(conn, 1, "Patched CVE under attack", "https://x.test/1")
    k2 = _add_vetted(conn, 2, "Ransomware crew leaks logs", "https://x.test/2")
    _stub_triage(monkeypatch, {
        k1: TriageResult(impact=9, cluster="cve-story", kind="exploit-activity",
                         cve_ids=["CVE-2026-1"]),
        k2: TriageResult(impact=9, cluster="plain-story", kind="breach")})


def test_run_summary_splits_source_coverage_by_cve(pipeline_env, monkeypatch):
    """The blended count averages two populations that differ by more than 2x
    and is dominated by CVE volume, so it cannot move enough to alarm."""
    conn, config, posted = pipeline_env
    _split_env(monkeypatch, conn, sourced={"plain-story"})
    assert report.run([], config, conn) == 0
    summary = store.latest_run(conn, "report")
    assert summary["stories_with_source_cve"] == 0
    assert summary["stories_without_source_cve"] == 1
    assert summary["stories_with_source_noncve"] == 1
    assert summary["stories_without_source_noncve"] == 0
    # the blended fields keep their meaning: 576 runs of history stay comparable
    assert summary["stories_with_source"] == 1
    assert summary["stories_without_source"] == 1


def test_run_summary_flags_a_source_rate_below_its_floor(pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    _split_env(monkeypatch, conn, sourced=set())
    assert report.run([], config, conn) == 0
    summary = store.latest_run(conn, "report")
    assert summary["cve_source_rate"] == 0.0
    assert summary["noncve_source_rate"] == 0.0
    assert summary["source_floor_breach"] is True


def test_run_summary_clears_the_breach_flag_when_both_rates_hold(
        pipeline_env, monkeypatch):
    conn, config, posted = pipeline_env
    _split_env(monkeypatch, conn, sourced={"cve-story", "plain-story"})
    assert report.run([], config, conn) == 0
    summary = store.latest_run(conn, "report")
    assert summary["cve_source_rate"] == 1.0
    assert summary["source_floor_breach"] is False


def test_run_summary_empty_bucket_is_not_a_breach(pipeline_env, monkeypatch):
    """A run with no CVE stories has no CVE rate to fall short of."""
    conn, config, posted = pipeline_env

    def fake_enrich_clusters(clusters, cfg, published=None, telemetry=None):
        return {c.label: enrich_mod.Enrichment(
            headline="h", tldr="t", bullets=[],
            best_coverage_url="https://outlet.test/a",
            original_source_url="https://vendor.test/adv") for c in clusters}

    monkeypatch.setattr(enrich_mod, "enrich_clusters", fake_enrich_clusters)
    k = _add_vetted(conn, 1, "Ransomware crew leaks logs", "https://x.test/2")
    _stub_triage(monkeypatch, {
        k: TriageResult(impact=9, cluster="plain-story", kind="breach")})
    assert report.run([], config, conn) == 0
    summary = store.latest_run(conn, "report")
    assert summary["cve_source_rate"] is None
    assert summary["source_floor_breach"] is False
