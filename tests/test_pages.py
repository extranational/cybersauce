"""pages.verify_published: classify why a pushed digest is not live.

No network and no wall clock: status_fn, the API fetcher, sleep and clock are
all injected, so each test drives the poll sequence directly. post_deploy_hook
is patched wherever a retrigger is possible, so no test can hit a real hook.
"""
import io
import json
from pathlib import Path

import pytest

from cybersauce.pipeline import pages

SHA = "6f2667bbdee6af39f8db91b41e485ed9f7acfd33"
URL = "https://www.example.com/digests/2026-11-05-1602/"


class Clock:
    """Monotonic fake: sleep() advances time, so timeouts are instant."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture(autouse=True)
def no_real_hooks(monkeypatch):
    """Every test records hook calls instead of firing one."""
    posted = []
    monkeypatch.setattr(
        pages, "post_deploy_hook", lambda url, **kw: posted.append(url) or True
    )
    return posted


def spec(**overrides):
    base = dict(
        site_base_url="https://www.example.com",
        project="site-project",
        token="tok",
        account_id="acct",
        deploy_hook="https://hooks.example.com/abc",
        poll_interval_s=20,
        build_timeout_s=100,
        retrigger=True,
    )
    base.update(overrides)
    return pages.VerifySpec(**base)


def api_fetch(deployments, logs=""):
    """Fake urlopen over a fixed deployment list and build log."""
    calls = []

    def fetch(request, timeout=None):
        url = request.full_url
        calls.append(url)
        if "/history/logs" in url:
            payload = {"success": True, "result": {"data": logs}}
        else:
            payload = {"success": True, "result": deployments}
        return io.BytesIO(json.dumps(payload).encode())

    fetch.calls = calls
    return fetch


def statuses(*values):
    seq = list(values)
    return lambda url: seq.pop(0) if len(seq) > 1 else seq[0]


def deployment(sha=SHA, status="success", dep_id="dep-1"):
    return {
        "id": dep_id,
        "latest_stage": {"name": "deploy", "status": status},
        "deployment_trigger": {"metadata": {"commit_hash": sha}},
    }


def verify(spec_kwargs=None, status_fn=None, deployments=(), logs="", **kwargs):
    clock = Clock()  # one clock for both sleep and time, or the poll never ends
    return pages.verify_published(
        spec(**(spec_kwargs or {})),
        kwargs.pop("url", URL),
        SHA,
        status_fn=status_fn or statuses(404),
        fetch=api_fetch(list(deployments), logs),
        sleep=clock.sleep,
        clock=clock,
    )


# ---- happy path -----------------------------------------------------------

def test_live_url_is_reported_without_touching_the_api():
    fetch = api_fetch([])
    outcome = pages.verify_published(
        spec(), URL, SHA, status_fn=statuses(200), fetch=fetch,
        sleep=lambda s: None, clock=Clock(),
    )
    assert outcome.ok and outcome.status == pages.LIVE
    assert fetch.calls == []  # no API calls spent when the page serves


def test_live_after_a_short_wait_still_passes():
    clock = Clock()
    outcome = pages.verify_published(
        spec(), URL, SHA, status_fn=statuses(404, 404, 200), fetch=api_fetch([]),
        sleep=clock.sleep, clock=clock,
    )
    assert outcome.ok and outcome.status == pages.LIVE
    assert clock.sleeps == [20, 20]


# ---- never enqueued (the 2026-11-05 case) ---------------------------------

def test_no_deployment_row_retriggers_and_then_passes(no_real_hooks):
    # The URL only starts serving once the hook has fired, which is what a real
    # retrigger looks like: 404 for the whole first wait, 200 after.
    outcome = verify(
        status_fn=lambda url: 200 if no_real_hooks else 404, deployments=[]
    )
    assert no_real_hooks == ["https://hooks.example.com/abc"]
    assert outcome.ok and outcome.status == pages.RETRIGGERED
    assert outcome.retriggered is True


def test_no_deployment_row_and_retrigger_still_missing_reports_failure(no_real_hooks):
    outcome = verify(status_fn=statuses(404), deployments=[])
    assert not outcome.ok and outcome.status == pages.NEVER_ENQUEUED
    assert len(no_real_hooks) == 1  # exactly one retrigger, never a loop


def test_no_deployment_and_no_hook_reports_never_enqueued(no_real_hooks):
    outcome = verify(spec_kwargs={"deploy_hook": ""}, deployments=[])
    assert outcome.status == pages.NEVER_ENQUEUED
    assert no_real_hooks == []


def test_retrigger_disabled_reports_never_enqueued_without_posting(no_real_hooks):
    outcome = verify(spec_kwargs={"retrigger": False}, deployments=[])
    assert outcome.status == pages.NEVER_ENQUEUED
    assert no_real_hooks == []


def test_short_sha_row_still_counts_as_enqueued(no_real_hooks):
    outcome = verify(deployments=[deployment(sha=SHA[:7])])
    assert outcome.status == pages.DEPLOYED_MISSING
    assert no_real_hooks == []


# ---- build failed ---------------------------------------------------------

def test_failed_build_is_reported_with_log_tail_and_never_retriggered(no_real_hooks):
    outcome = verify(
        deployments=[deployment(status="failure")],
        logs="step: npm run build\nerror: Module not found",
    )
    assert not outcome.ok and outcome.status == pages.BUILD_FAILED
    assert "Module not found" in outcome.message()
    assert outcome.deployment_id == "dep-1"
    assert no_real_hooks == []


def test_successful_deployment_with_404_is_a_routing_bug(no_real_hooks):
    outcome = verify(deployments=[deployment(status="success")])
    assert not outcome.ok and outcome.status == pages.DEPLOYED_MISSING
    assert no_real_hooks == []


def test_still_building_after_timeout_is_not_retriggered(no_real_hooks):
    outcome = verify(deployments=[deployment(status="active")])
    assert outcome.status == pages.STILL_BUILDING
    assert no_real_hooks == []


# ---- credentials absent / API broken --------------------------------------

def test_no_credentials_still_checks_the_url_and_reports_unverified(no_real_hooks):
    outcome = verify(spec_kwargs={"token": "", "account_id": "", "deploy_hook": ""})
    assert not outcome.ok and outcome.status == pages.UNVERIFIED
    assert "404" in outcome.message()
    assert no_real_hooks == []


def test_api_failure_with_a_hook_retriggers_rather_than_staying_silent(no_real_hooks):
    outcome = verify(
        spec_kwargs={"token": ""},
        status_fn=lambda url: 200 if no_real_hooks else 404,
    )
    assert outcome.ok and outcome.status == pages.RETRIGGERED
    assert len(no_real_hooks) == 1


# ---- spec plumbing --------------------------------------------------------

def test_url_for_uses_the_feed_directory_and_stem():
    assert spec().url_for(Path("content/digests"), "2026-11-05-1602.mdx") == URL


def test_from_config_disabled_returns_none():
    assert pages.VerifySpec.from_config({"enabled": False}) is None
    assert pages.VerifySpec.from_config({}) is None


def test_from_config_reads_credentials_from_the_env_file(tmp_path, monkeypatch):
    # The host really does export these; clear them or the process wins.
    for name in ("CF_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "CF_PAGES_DEPLOY_HOOK_SITE_PROJECT"):
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        "CF_API_TOKEN=tok-from-file\n"
        "export CLOUDFLARE_ACCOUNT_ID='acct-from-file'\n"
        "CF_PAGES_DEPLOY_HOOK_SITE_PROJECT=https://hooks.example.com/abc\n",
        encoding="utf-8",
    )
    built = pages.VerifySpec.from_config(
        {
            "enabled": True,
            "project": "site-project",
            "site_base_url": "https://www.example.com/",
            "token_env": "CF_API_TOKEN",
            "account_id_env": "CLOUDFLARE_ACCOUNT_ID",
            "deploy_hook_env": "CF_PAGES_DEPLOY_HOOK_SITE_PROJECT",
        },
        env_file=env_file,
    )
    assert built.token == "tok-from-file"
    assert built.account_id == "acct-from-file"
    assert built.deploy_hook == "https://hooks.example.com/abc"
    assert built.site_base_url == "https://www.example.com"  # trailing slash trimmed
    assert built.can_query_api is True


def test_process_env_wins_over_the_env_file(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("CF_API_TOKEN=from-file\n", encoding="utf-8")
    monkeypatch.setenv("CF_API_TOKEN", "from-process")
    assert pages.env("CF_API_TOKEN", env_file=env_file) == "from-process"


def test_missing_env_file_is_not_an_error(tmp_path):
    assert pages.env("CF_API_TOKEN", env_file=tmp_path / "nope.env") == ""


def test_http_probe_sends_a_browser_agent(monkeypatch):
    """The site's WAF 403s urllib's default agent; that must not read as 'down'."""
    seen = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=None):
        seen["agent"] = request.get_header("User-agent")
        seen["url"] = request.full_url
        return Response()

    monkeypatch.setattr(pages.urllib.request, "urlopen", fake_urlopen)
    assert pages.http_status(URL) == 200
    assert "Mozilla/5.0" in seen["agent"]
    assert "_cb=" in seen["url"]  # cache-buster

