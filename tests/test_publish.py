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
