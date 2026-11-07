"""publish(): file write + git add/commit/push with rebase retry."""
import subprocess
from pathlib import Path

import pytest

from cybersauce.pipeline import publish

TS = "2026-07-14-1500"
FILENAME = f"{TS}.mdx"
CONTENT = "---\ntitle: x\n---\n\nbody\n"


@pytest.fixture
def site_repo(tmp_path) -> Path:
    (tmp_path / ".git").mkdir()
    return tmp_path


class FakeGit:
    """Scripted subprocess.run replacement: pops one result per git call."""

    def __init__(self, results):
        self.results = list(results)  # (returncode, stdout, stderr)
        self.calls = []

    def __call__(self, args, **kwargs):
        self.calls.append((tuple(args), kwargs))
        code, out, err = self.results.pop(0)
        return subprocess.CompletedProcess(args, code, stdout=out, stderr=err)


OK = (0, "", "")


def run_publish(monkeypatch, site_repo, results):
    fake = FakeGit(results)
    monkeypatch.setattr(publish.subprocess, "run", fake)
    path = publish.publish(CONTENT, FILENAME, site_repo, TS)
    return fake, path


def test_success_writes_file_and_runs_add_commit_push(monkeypatch, site_repo):
    fake, path = run_publish(monkeypatch, site_repo, [OK, OK, OK])
    dest = site_repo / "content" / "digests" / FILENAME
    assert path == dest
    assert dest.read_bytes() == CONTENT.encode()  # UTF-8, LF endings preserved
    cmds = [c[0] for c in fake.calls]
    assert cmds[0][:2] == ("git", "add") and cmds[0][-1].endswith(FILENAME)
    assert cmds[1][:2] == ("git", "commit")
    assert f"content(digests): {TS} digest" in cmds[1]
    assert cmds[2] == ("git", "push", "origin", "main")
    assert all(c[1]["cwd"] == str(site_repo) for c in fake.calls)


def test_custom_branch_is_used_for_push_and_rebase(monkeypatch, site_repo):
    fake = FakeGit([OK, OK, (1, "", "rejected: fetch first"), OK, OK])
    monkeypatch.setattr(publish.subprocess, "run", fake)

    publish.publish(CONTENT, FILENAME, site_repo, TS, branch="staging")

    cmds = [c[0] for c in fake.calls]
    assert cmds[2] == ("git", "push", "origin", "staging")
    assert cmds[3] == ("git", "pull", "--rebase", "origin", "staging")
    assert cmds[4] == ("git", "push", "origin", "staging")


def test_rejected_push_rebases_and_retries(monkeypatch, site_repo):
    fake, _ = run_publish(
        monkeypatch,
        site_repo,
        [OK, OK, (1, "", "rejected: fetch first"), OK, OK],
    )
    cmds = [c[0] for c in fake.calls]
    assert cmds[3] == ("git", "pull", "--rebase", "origin", "main")
    assert cmds[4] == ("git", "push", "origin", "main")


def test_push_failing_twice_raises(monkeypatch, site_repo):
    with pytest.raises(publish.PublishError, match="push"):
        run_publish(
            monkeypatch,
            site_repo,
            [OK, OK, (1, "", "rejected"), OK, (1, "", "still rejected")],
        )


def test_rebase_failure_raises(monkeypatch, site_repo):
    with pytest.raises(publish.PublishError, match="rebase"):
        run_publish(
            monkeypatch,
            site_repo,
            [OK, OK, (1, "", "rejected"), (1, "", "conflict")],
        )


def test_nothing_to_commit_is_success_without_push(monkeypatch, site_repo):
    fake, _ = run_publish(
        monkeypatch, site_repo, [OK, (1, "nothing to commit, working tree clean", "")]
    )
    assert len(fake.calls) == 2  # no push attempted


def test_commit_failure_raises(monkeypatch, site_repo):
    with pytest.raises(publish.PublishError, match="commit"):
        run_publish(monkeypatch, site_repo, [OK, (1, "", "fatal: bad config")])


def test_custom_content_dir_routes_path_and_commit_scope(monkeypatch, site_repo):
    fake = FakeGit([OK, OK, OK])
    monkeypatch.setattr(publish.subprocess, "run", fake)
    content_dir = Path("content") / "rollout"
    path = publish.publish(CONTENT, FILENAME, site_repo, TS, content_dir=content_dir)
    dest = site_repo / "content" / "rollout" / FILENAME
    assert path == dest
    assert dest.read_bytes() == CONTENT.encode()
    cmds = [c[0] for c in fake.calls]
    # file path routed under the custom directory
    assert cmds[0][:2] == ("git", "add")
    assert cmds[0][-1] == (content_dir / FILENAME).as_posix()
    # commit scope derived from the directory name
    assert cmds[1][:2] == ("git", "commit")
    assert f"content(rollout): {TS} digest" in cmds[1]


def test_missing_checkout_raises(monkeypatch, tmp_path):
    with pytest.raises(publish.PublishError, match="checkout"):
        publish.publish(CONTENT, FILENAME, tmp_path / "nope", TS)


def test_not_a_git_repo_raises(monkeypatch, tmp_path):
    with pytest.raises(publish.PublishError, match="checkout"):
        publish.publish(CONTENT, FILENAME, tmp_path, TS)  # exists, but no .git


# ---- post-push verification ----------------------------------------------

SHA = "6f2667bbdee6af39f8db91b41e485ed9f7acfd33"
SPEC = publish.pages.VerifySpec(
    site_base_url="https://www.example.com", project="site-project"
)


def run_with_verify(monkeypatch, site_repo, outcome):
    """publish() + rev-parse HEAD + a stubbed verify_published."""
    fake = FakeGit([OK, OK, OK, (0, SHA + "\n", "")])
    monkeypatch.setattr(publish.subprocess, "run", fake)
    seen = {}
    monkeypatch.setattr(
        publish.pages,
        "verify_published",
        lambda spec, url, sha: seen.update(spec=spec, url=url, sha=sha) or outcome,
    )
    result = publish.publish(CONTENT, FILENAME, site_repo, TS, verify=SPEC)
    return fake, seen, result


def test_verify_runs_against_the_pushed_sha_and_live_url(monkeypatch, site_repo):
    fake, seen, _ = run_with_verify(
        monkeypatch, site_repo, publish.pages.Outcome(True, publish.pages.LIVE)
    )
    assert [c[0] for c in fake.calls][-1] == ("git", "rev-parse", "HEAD")
    assert seen["sha"] == SHA
    assert seen["url"] == "https://www.example.com/digests/2026-07-14-1500/"
    assert seen["spec"] is SPEC


def test_verify_failure_raises_after_a_successful_push(monkeypatch, site_repo):
    outcome = publish.pages.Outcome(
        False, publish.pages.NEVER_ENQUEUED, "no deployment enqueued for 6f2667b"
    )
    with pytest.raises(publish.PublishError) as err:
        run_with_verify(monkeypatch, site_repo, outcome)
    message = str(err.value)
    assert "not live" in message and "never_enqueued" in message
    # the digest was still written and pushed -- only the live check failed
    assert (site_repo / "content" / "digests" / FILENAME).exists()


def test_no_verify_spec_means_no_rev_parse_and_no_http(monkeypatch, site_repo):
    fake, _ = run_publish(monkeypatch, site_repo, [OK, OK, OK])
    assert [c[0] for c in fake.calls] == [
        ("git", "add", "content/digests/" + FILENAME),
        ("git", "commit", "-m", f"content(digests): {TS} digest"),
        ("git", "push", "origin", "main"),
    ]
