"""Verify a published digest actually reached the live site, and classify why not.

A successful ``git push`` proves only that git was written to. Cloudflare Pages
can ignore a push outright -- no deployment row ever appears for the commit --
or run a build that fails. Neither is visible from the publisher's log line,
which is how a digest can be posted to Slack and stay missing from the site for
an hour (2026-11-05: commit pushed, no build enqueued, site served the previous
deployment until an empty commit was pushed by hand).

So the publisher polls the live URL and, when it stays 404, reads the project's
deployment record for the pushed commit:

  no row for the commit      -> never enqueued   -> retrigger (deploy hook)
  row, stage status=failure  -> build broke      -> report with build-log tail
  row, stage status=success  -> routing bug      -> report, do not retrigger
  row, still building        -> keep polling     -> then report

Only the first case is retried: re-pushing a build that failed just fails again
and burns a build, and a page that deployed but 404s is a different bug.

Credentials are read from the environment with a fallback to the Hermes env
file, so one account-scoped token can serve every project on this host without
being copied into each repo.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

API_ROOT = "https://api.cloudflare.com/client/v4"
# The site's WAF answers 403 to urllib's default "Python-urllib/3.x" agent, which
# would read as "page is not live" and trigger a needless retrigger. A browser
# agent is what makes the probe measure the page rather than the bot rule.
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)
DEFAULT_ENV_FILE = Path.home() / ".hermes" / ".env"
HTTP_TIMEOUT = 20
LOG_TAIL_CHARS = 1200

# Outcome.status values.
LIVE = "live"
RETRIGGERED = "retriggered"
NEVER_ENQUEUED = "never_enqueued"
BUILD_FAILED = "build_failed"
DEPLOYED_MISSING = "deployed_missing"
STILL_BUILDING = "still_building"
UNVERIFIED = "unverified"


class PagesApiError(Exception):
    pass


def env(name: str, *, env_file: Path | None = None) -> str:
    """os.environ first, then the Hermes env file.

    cybersauce only loads its own ``<root>/.env``, so host-wide credentials are
    otherwise invisible to it.
    """
    value = os.environ.get(name, "").strip()
    if value:
        return value
    path = env_file or Path(os.environ.get("HERMES_ENV_FILE") or DEFAULT_ENV_FILE)
    return _read_env_file(path).get(name, "")


def _read_env_file(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key.removeprefix("export ").strip()
        values[key] = value.strip().strip("'\"")
    return values


@dataclass
class VerifySpec:
    """Everything needed to prove the artifact is live, and to retrigger it."""

    site_base_url: str
    project: str
    token: str = ""
    account_id: str = ""
    deploy_hook: str = ""
    poll_interval_s: float = 20.0
    build_timeout_s: float = 420.0
    retrigger: bool = True

    @classmethod
    def from_config(cls, cfg: dict, *, env_file: Path | None = None) -> "VerifySpec | None":
        """Build from the `mdx.verify` YAML block. None when disabled."""
        if not cfg or not cfg.get("enabled"):
            return None
        return cls(
            site_base_url=str(cfg.get("site_base_url") or "").rstrip("/"),
            project=str(cfg.get("project") or ""),
            token=env(str(cfg.get("token_env") or "CF_API_TOKEN"), env_file=env_file),
            account_id=env(
                str(cfg.get("account_id_env") or "CLOUDFLARE_ACCOUNT_ID"),
                env_file=env_file,
            ),
            deploy_hook=env(
                str(cfg.get("deploy_hook_env") or ""), env_file=env_file
            ) if cfg.get("deploy_hook_env") else "",
            poll_interval_s=float(cfg.get("poll_interval_s", 20)),
            build_timeout_s=float(cfg.get("build_timeout_s", 420)),
            retrigger=bool(cfg.get("retrigger", True)),
        )

    def url_for(self, content_dir: Path, filename: str) -> str:
        """Live URL of a digest: <base>/<feed>/<slug>/ (Pages 308s to the slash)."""
        feed = Path(content_dir).name
        return f"{self.site_base_url}/{feed}/{Path(filename).stem}/"

    @property
    def can_query_api(self) -> bool:
        return bool(self.token and self.account_id and self.project)


@dataclass
class Outcome:
    ok: bool
    status: str
    detail: str = ""
    deployment_id: str = ""
    retriggered: bool = False
    extra: dict = field(default_factory=dict)

    def message(self) -> str:
        bits = [self.detail or self.status]
        if self.deployment_id:
            bits.append(f"deployment={self.deployment_id}")
        if self.retriggered:
            bits.append("a retrigger was issued")
        return "; ".join(bits)


def _api(spec: VerifySpec, suffix: str, *, fetch=None) -> object:
    if not spec.can_query_api:
        raise PagesApiError("no Cloudflare credentials configured")
    url = f"{API_ROOT}/accounts/{spec.account_id}/{suffix}"
    request = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {spec.token}"}
    )
    opener = fetch or urllib.request.urlopen
    try:
        with opener(request, timeout=HTTP_TIMEOUT) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        # Cloudflare explains *why* in the body (code 10000 = token is valid but
        # lacks this permission, 1000 = token itself is not valid). Discarding it
        # leaves only "HTTP Error 403", which is undiagnosable.
        raise PagesApiError(_describe_http_error(e)) from e
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise PagesApiError(f"request failed: {e}") from e
    if not payload.get("success"):
        raise PagesApiError(f"API error: {payload.get('errors')}")
    return payload.get("result")


def _describe_http_error(error: urllib.error.HTTPError) -> str:
    try:
        body = json.loads(error.read().decode("utf-8"))
    except (OSError, ValueError, AttributeError):
        return f"HTTP {error.code}: {error.reason}"
    errors = body.get("errors") or []
    detail = "; ".join(
        f"{e.get('code')}: {e.get('message')}"
        for e in errors
        if isinstance(e, dict)
    )
    return f"HTTP {error.code}: {detail or body}"


def find_deployment(spec: VerifySpec, sha: str, *, fetch=None) -> dict | None:
    """The production deployment for `sha`, or None if Pages never enqueued one."""
    result = _api(
        spec,
        f"pages/projects/{spec.project}/deployments?env=production&per_page=25",
        fetch=fetch,
    )
    for deployment in result or []:
        committed = (
            (deployment.get("deployment_trigger") or {}).get("metadata") or {}
        ).get("commit_hash") or ""
        if committed and (committed.startswith(sha) or sha.startswith(committed)):
            return deployment
    return None


def stage_status(deployment: dict) -> str:
    return str((deployment.get("latest_stage") or {}).get("status") or "unknown")


def deployment_logs(spec: VerifySpec, deployment_id: str, *, fetch=None) -> str:
    try:
        result = _api(
            spec,
            f"pages/projects/{spec.project}/deployments/{deployment_id}/history/logs",
            fetch=fetch,
        )
    except PagesApiError as e:
        return f"(build log unavailable: {e})"
    text = result.get("data") if isinstance(result, dict) else None
    if not text:
        return "(no build log returned)"
    return text.strip()[-LOG_TAIL_CHARS:]


def http_status(url: str, *, timeout: int = HTTP_TIMEOUT) -> int:
    """Status of the live URL; a cache-buster keeps a stale edge 404 from lying."""
    probe = f"{url}{'&' if '?' in url else '?'}_cb={int(time.time())}"
    request = urllib.request.Request(
        probe,
        method="GET",
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0


def post_deploy_hook(url: str, *, timeout: int = HTTP_TIMEOUT) -> bool:
    """Retrigger a Pages build. The hook URL is a bearer credential."""
    request = urllib.request.Request(url, data=b"", method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status == 200
    except (urllib.error.URLError, OSError):
        return False


def _wait_live(
    url: str,
    spec: VerifySpec,
    *,
    status_fn,
    sleep,
    clock,
    budget_s: float | None = None,
) -> bool:
    deadline = clock() + (spec.build_timeout_s if budget_s is None else budget_s)
    while True:
        if status_fn(url) == 200:
            return True
        if clock() >= deadline:
            return False
        sleep(spec.poll_interval_s)


def verify_published(
    spec: VerifySpec,
    url: str,
    sha: str,
    *,
    status_fn=None,
    fetch=None,
    sleep=time.sleep,
    clock=time.monotonic,
) -> Outcome:
    """Poll the live URL; classify a persistent 404 against the deployment record.

    Never raises: the caller has already pushed and posted, so the outcome is
    reported, not thrown. `status_fn`/`fetch`/`sleep`/`clock` are injected for
    tests (no network, no wall-clock).
    """
    status_fn = status_fn or http_status
    short = sha[:7]

    if _wait_live(url, spec, status_fn=status_fn, sleep=sleep, clock=clock):
        return Outcome(True, LIVE, f"{url} serves after the push ({short})")

    # Still 404. Classify, checking the deployment record at most twice per poll.
    deployment = None
    api_error = ""
    try:
        deployment = find_deployment(spec, sha, fetch=fetch)
    except PagesApiError as e:
        api_error = str(e)

    if deployment is None:
        if not api_error:
            if not (spec.retrigger and spec.deploy_hook):
                return Outcome(
                    False,
                    NEVER_ENQUEUED,
                    f"no Cloudflare Pages deployment enqueued for {short}; "
                    f"{url} is 404 (no retrigger configured)",
                )
            if not post_deploy_hook(spec.deploy_hook):
                return Outcome(
                    False,
                    NEVER_ENQUEUED,
                    f"no deployment enqueued for {short} and the deploy hook "
                    f"call failed",
                )
            if _wait_live(url, spec, status_fn=status_fn, sleep=sleep, clock=clock):
                return Outcome(
                    True,
                    RETRIGGERED,
                    f"push {short} was never built; retriggered via deploy hook "
                    f"and {url} now serves",
                    retriggered=True,
                )
            return Outcome(
                False,
                NEVER_ENQUEUED,
                f"push {short} was never built; retriggered once and {url} is "
                f"still 404",
                retriggered=True,
            )
        # No usable API credentials/response: retrigger blind rather than stay
        # silent, since the failure mode being fixed is a silently dropped push.
        if spec.retrigger and spec.deploy_hook:
            if post_deploy_hook(spec.deploy_hook) and _wait_live(
                url, spec, status_fn=status_fn, sleep=sleep, clock=clock
            ):
                return Outcome(
                    True,
                    RETRIGGERED,
                    f"{url} was 404 and Pages could not be queried ({api_error}); "
                    f"retriggered and it now serves",
                    retriggered=True,
                )
        return Outcome(
            False,
            UNVERIFIED,
            f"{url} is 404 and Pages could not be queried ({api_error or 'no credentials'})",
        )

    deployment_id = str(deployment.get("id") or "")
    status = stage_status(deployment)
    if status == "failure":
        log = deployment_logs(spec, deployment_id, fetch=fetch)
        return Outcome(
            False,
            BUILD_FAILED,
            f"build for {short} failed\n{log}",
            deployment_id=deployment_id,
        )
    if status != "success":
        return Outcome(
            False,
            STILL_BUILDING,
            f"deployment for {short} is still '{status}' after "
            f"{spec.build_timeout_s:.0f}s; {url} is 404",
            deployment_id=deployment_id,
        )
    return Outcome(
        False,
        DEPLOYED_MISSING,
        f"deployment for {short} succeeded but {url} is 404 — routing/permalink "
        f"problem, not a build",
        deployment_id=deployment_id,
    )
