"""Write a validated MDX digest into the site checkout and push it to main.

Per docs/digest-feed-authoring-spec.md: automated commits
touch only content/digests/ (never `git add -A`), use the commit message
convention `content(digests): <ts> digest`, and on push rejection do one
`git pull --rebase origin main` then push again — content-only commits never
conflict because nothing else touches that directory.

Auth: the gh CLI's git credential helper on the host (see DEPLOY.md). No
tokens are handled here; git is resolved from PATH.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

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
) -> Path:
    """Write <content_dir>/<filename>, commit, push to origin main.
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

    push = _git(["push", "origin", "main"], site_repo)
    if push.returncode != 0:
        rebase = _git(["pull", "--rebase", "origin", "main"], site_repo)
        if rebase.returncode != 0:
            raise PublishError(f"git pull --rebase failed: {_excerpt(rebase)}")
        push = _git(["push", "origin", "main"], site_repo)
        if push.returncode != 0:
            raise PublishError(f"git push failed after rebase: {_excerpt(push)}")

    return dest
