"""Write a validated MDX digest into the site checkout and push it to a branch.

Per docs/digest-feed-authoring-spec.md: automated commits
touch only content/digests/ (never `git add -A`), use the commit message
convention `content(digests): <ts> digest`, and on push rejection do one
`git pull --rebase origin <branch>` then push again — content-only commits never
conflict because nothing else touches that directory.

Auth: the gh CLI's git credential helper on the host (see DEPLOY.md). No
tokens are handled here; git is resolved from PATH.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from . import pages

GIT_TIMEOUT = 120  # seconds per git command
CONTENT_DIR = Path("content") / "digests"


class PublishError(Exception):
    pass


def _git(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=GIT_TIMEOUT,
    )


def _excerpt(proc: subprocess.CompletedProcess) -> str:
    return (proc.stderr or proc.stdout or "").strip()[:300]


def publish(
    content: str,
    filename: str,
    site_repo: Path,
    timestamp: str,
    content_dir: Path = CONTENT_DIR,
    branch: str = "main",
    verify: "pages.VerifySpec | None" = None,
) -> Path:
    """Write <content_dir>/<filename>, commit, and push to ``origin/branch``.
    Returns the written path. Raises PublishError on any failure.

    The commit scope is derived from content_dir.name, so the message stays
    `content(<scope>): <ts> digest`. The default (content/digests) preserves
    the historical behavior exactly."""
    if not site_repo.is_dir() or not (site_repo / ".git").exists():
        raise PublishError(f"site checkout not found at {site_repo}")

    dest_dir = site_repo / content_dir
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / filename
    dest.write_text(content, encoding="utf-8", newline="\n")

    rel = (content_dir / filename).as_posix()
    add = _git(["add", rel], site_repo)
    if add.returncode != 0:
        raise PublishError(f"git add failed: {_excerpt(add)}")

    commit = _git(["commit", "-m", f"content({content_dir.name}): {timestamp} digest"], site_repo)
    if commit.returncode != 0:
        if "nothing to commit" in (commit.stdout + commit.stderr):
            # Idempotent re-run in the same minute: already published.
            return dest
        raise PublishError(f"git commit failed: {_excerpt(commit)}")

    push = _git(["push", "origin", branch], site_repo)
    if push.returncode != 0:
        rebase = _git(["pull", "--rebase", "origin", branch], site_repo)
        if rebase.returncode != 0:
            raise PublishError(f"git pull --rebase failed: {_excerpt(rebase)}")
        push = _git(["push", "origin", branch], site_repo)
        if push.returncode != 0:
            raise PublishError(f"git push failed after rebase: {_excerpt(push)}")

    if verify is not None:
        _verify_live(verify, site_repo, content_dir, filename)

    return dest


def _verify_live(
    verify: "pages.VerifySpec", site_repo: Path, content_dir: Path, filename: str
) -> None:
    """Prove the pushed digest is live; raise with the classification if not.

    The push already happened, so a failure here means "in git but not on the
    site" -- the case that used to be invisible because the log line only ever
    said `published <path>`. Reporting it as a PublishError surfaces it in the
    run record instead of leaving a silently missing post.
    """
    head = _git(["rev-parse", "HEAD"], site_repo)
    sha = head.stdout.strip()
    if head.returncode != 0 or not sha:
        raise PublishError(f"git rev-parse HEAD failed: {_excerpt(head)}")

    url = verify.url_for(content_dir, filename)
    outcome = pages.verify_published(verify, url, sha)
    if not outcome.ok:
        raise PublishError(
            f"pushed {sha[:7]} but {url} is not live ({outcome.status}): "
            f"{outcome.message()}"
        )
    print(f"verified live: {url} ({outcome.status})")
