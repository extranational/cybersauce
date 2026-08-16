# MDX Frontmatter/Body Split Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Split MDX digest generation so an LLM emits only the bounded frontmatter and a deterministic converter renders the body from the posted Slack report, eliminating the token-cap truncation that dropped CVEs from the 2026-08-15 digest.

**Architecture:** A new `mdx_body.render_body(report)` converts the posted Slack mrkdwn report to the MDX Markdown body via a line-oriented state machine (frame-drop → section headers → story blocks → one-liners → generic single-line items). `mdx.generate()` becomes `mdx.generate_frontmatter()` (returns only the `---…---` block, small `max_tokens`). The worker assembles `frontmatter + "\n\n" + body` and runs the unchanged `validate()`.

**Tech Stack:** Python 3, `pytest`, `pyyaml`, OpenAI/OpenRouter client. Tests run from the repo root; `tests/conftest.py` provides `make_config`.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-08-15-mdx-frontmatter-body-split-design.md`.
- Dependency direction: `mdx_body` may import from `mdx` and `render`; `mdx` must NEVER import `mdx_body` (avoids an import cycle — the worker imports both).
- All body URLs must originate in the source report (structural, since the body is parsed from it); frontmatter `top_stories` URLs remain LLM-produced and are still checked by `validate()`.
- `_publish_mdx` must never raise (Slack has already posted); failures return `(None, error)`.
- The tier-emoji `⚠️` is two code points (U+26A0 U+FE0F). Match tier emojis with an **alternation** `(?:🔥|🚨|⚠️|📌)`, never a character class `[🔥🚨⚠️📌]` (a class matches only the first code point and silently fails on `⚠️`).
- Run tests with `python -m pytest` from `<repo root>`.

---

### Task 1: `mdx_body` module — frame, section headers, generic items, inline conversion

**Files:**
- Create: `src/cybersauce/pipeline/mdx_body.py`
- Test: `tests/test_mdx_body.py`

**Interfaces:**
- Consumes: `mdx._unescape_mrkdwn(str) -> str`, `mdx._escape_body(str) -> str` (existing in `src/cybersauce/pipeline/mdx.py`); `render._HEADER_RE`, `render._REPORT_LINK_RE` (existing in `src/cybersauce/pipeline/render.py`).
- Produces: `render_body(report: str) -> str` (full MDX body, MDX-escaped, single-item lines prefixed `- `). `_convert_inline(text: str) -> str` (link tokens + bold + entity-unescape, NOT MDX-escaped). Later tasks add story-block and one-liner handling to `render_body`.

- [ ] **Step 1: Write the failing test**

Create `tests/test_mdx_body.py`:

```python
"""Deterministic Slack-report -> MDX body conversion. Pure: no LLM, no git."""
from cybersauce.pipeline import mdx_body


def test_section_header_becomes_h2_with_emoji():
    report = "🔓 *CVEs & KEV*\n`CVE-2026-1` — CVSS 9.9 — bad bug"
    out = mdx_body.render_body(report)
    assert "## 🔓 CVEs & KEV" in out


def test_drops_digest_header_and_monitoring_lines():
    report = (
        "🔐 *CyberSauce Intel — Aug 15, 2026 — 8:00 AM PDT*\n"
        "_Monitoring 60 sources_\n"
        "\n"
        "🔓 *CVEs & KEV*\n"
        "`CVE-2026-1` — CVSS 9.9 — bad bug"
    )
    out = mdx_body.render_body(report)
    assert "CyberSauce Intel" not in out
    assert "Monitoring" not in out


def test_roundup_line_link_token_converted_and_listed():
    report = (
        "🔓 *CVEs & KEV*\n"
        "<https://cve.example.com/CVE-2026-1|CVE-2026-1> — Acme Widget — CVSS 9.9 — heap overflow [KEV]"
    )
    out = mdx_body.render_body(report)
    assert "- [CVE-2026-1](https://cve.example.com/CVE-2026-1) — Acme Widget — CVSS 9.9 — heap overflow [KEV]" in out


def test_rolled_up_vendor_line_bold_converted():
    report = "🔓 *CVEs & KEV*\n*Acme*: 5 CVEs (worst 9.8, 2 in KEV)"
    out = mdx_body.render_body(report)
    assert "- **Acme**: 5 CVEs (worst 9.8, 2 in KEV)" in out


def test_body_lt_from_entity_is_mdx_escaped():
    # escape_mrkdwn rendered "<" as "&lt;" in the report; MDX needs "\<".
    report = "🔓 *CVEs & KEV*\n`CVE-2026-2` — CVSS 7.1 — affects marimo &lt; 0.23.15"
    out = mdx_body.render_body(report)
    assert r"marimo \< 0.23.15" in out


def test_convert_inline_bold_and_link():
    assert mdx_body._convert_inline("*Acme* <https://x.example/a|site>") == "**Acme** [site](https://x.example/a)"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_mdx_body.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'cybersauce.pipeline.mdx_body'`.

- [ ] **Step 3: Write minimal implementation**

Create `src/cybersauce/pipeline/mdx_body.py`:

```python
"""Deterministically convert a posted Slack mrkdwn report into the MDX digest
body. The frontmatter is produced separately by an LLM
(mdx.generate_frontmatter); rendering the body in code means a long CVE roundup
can never overrun a token budget and truncate. See
docs/superpowers/specs/2026-08-15-mdx-frontmatter-body-split-design.md.

Dependency direction: this module imports from mdx and render; mdx must never
import this module (the worker imports both).
"""
from __future__ import annotations

import re

from cybersauce.pipeline import mdx, render

# --- report frame (dropped) --------------------------------------------------
_DIGEST_HEADER_RE = re.compile(r"^🔐 ")
_MONITORING_RE = re.compile(r"^_Monitoring .*_$")
# A line wholly wrapped in italics is frame/footer, never content.
_ITALIC_ONLY_RE = re.compile(r"^_[^_].*_$")

# --- section header: "<emoji> *TEXT*" (identical to render._HEADER_RE) --------
_SECTION_HEADER_RE = render._HEADER_RE
_SECTION_PARTS_RE = re.compile(r"^(.*?)\*([^*]+)\*\s*$")

# --- inline conversion -------------------------------------------------------
_LINK_TOKEN_RE = render._REPORT_LINK_RE  # <url> or <url|label>
_BOLD_RE = re.compile(r"\*([^*]+)\*")


def _link_sub(m: re.Match) -> str:
    url, label = m.group(1), m.group(2)
    return f"[{label}]({url})" if label is not None else url


def _convert_inline(text: str) -> str:
    """mrkdwn link tokens + bold -> Markdown, and undo mrkdwn entity escaping.
    Does NOT MDX-escape '<{}': render_body escapes the whole body once."""
    text = _LINK_TOKEN_RE.sub(_link_sub, text)
    text = _BOLD_RE.sub(r"**\1**", text)
    return mdx._unescape_mrkdwn(text)


def render_body(report: str) -> str:
    lines = report.splitlines()
    out: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        ln = lines[i]
        if not ln.strip():
            i += 1
            continue
        if _DIGEST_HEADER_RE.match(ln) or _MONITORING_RE.match(ln) or _ITALIC_ONLY_RE.match(ln):
            i += 1
            continue
        if _SECTION_HEADER_RE.match(ln):
            hm = _SECTION_PARTS_RE.match(ln)
            out += ["", f"## {hm.group(1).strip()} {hm.group(2).strip()}", ""]
            i += 1
            continue
        # Generic single-line item (roundup, rolled-up vendor, source-backfill).
        out += ["- " + _convert_inline(ln), ""]
        i += 1
    body = re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()
    return mdx._escape_body(body)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_mdx_body.py -v`
Expected: PASS (6 passed).

- [ ] **Step 5: Commit**

```bash
git add src/cybersauce/pipeline/mdx_body.py tests/test_mdx_body.py
git commit -m "feat(mdx): deterministic body converter — frame, headers, roundup lines"
```

---

### Task 2: One-liner conversion

**Files:**
- Modify: `src/cybersauce/pipeline/mdx_body.py`
- Test: `tests/test_mdx_body.py`

**Interfaces:**
- Consumes: `render_body`, `_convert_inline` (Task 1).
- Produces: `render_body` now converts one-liners `• *Label* (N)[ \`CVE\`] — <url|src>` to `- **Label** — [src](url)` (impact score and CVE code dropped, per mdx.md rule 34). Source-backfill lines (`📄 Source for *X* — <url|host>`) continue to flow through the generic path, which already yields `- 📄 Source for **X** — [host](url)`.

- [ ] **Step 1: Write the failing test**

Append to `tests/test_mdx_body.py`:

```python
def test_one_liner_drops_score_and_reformats():
    report = "📋 *ADVISORIES*\n• *Acme patches auth bypass* (6) — <https://acme.example/adv|Acme>"
    out = mdx_body.render_body(report)
    assert "- **Acme patches auth bypass** — [Acme](https://acme.example/adv)" in out
    assert "(6)" not in out


def test_one_liner_with_cve_code_drops_code_and_score():
    report = "📋 *ADVISORIES*\n• *Foo bug* (5) `CVE-2026-9` — <https://foo.example/x|Foo Feed>"
    out = mdx_body.render_body(report)
    assert "- **Foo bug** — [Foo Feed](https://foo.example/x)" in out


def test_one_liner_without_link_keeps_plain_source():
    report = "📋 *ADVISORIES*\n• *Bare item* (4) — Some Source"
    out = mdx_body.render_body(report)
    assert "- **Bare item** — Some Source" in out


def test_source_backfill_line_via_generic_path():
    report = "📋 *ADVISORIES*\n📄 Source for *Earlier story* — <https://vendor.example/doc|vendor.example>"
    out = mdx_body.render_body(report)
    assert "- 📄 Source for **Earlier story** — [vendor.example](https://vendor.example/doc)" in out
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_mdx_body.py -k one_liner -v`
Expected: FAIL — one-liner lines currently render via the generic path as `- • **Acme patches auth bypass** (6) — …` (leftover `• ` and `(6)`).

- [ ] **Step 3: Write minimal implementation**

In `src/cybersauce/pipeline/mdx_body.py`, add the regex near the other patterns:

```python
# --- one-liner: "• *Label* (N)[ `CVE`] — <url|src>" (render.one_liner) --------
_ONE_LINER_RE = re.compile(r"^• \*(.+?)\* \(\d+\)(?: `[^`]+`)? — (.+)$")
```

In `render_body`, insert this branch immediately BEFORE the generic single-line branch:

```python
        om = _ONE_LINER_RE.match(ln)
        if om:
            label = mdx._unescape_mrkdwn(om.group(1))
            src = _convert_inline(om.group(2))
            out += [f"- **{label}** — {src}", ""]
            i += 1
            continue
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_mdx_body.py -v`
Expected: PASS (10 passed).

- [ ] **Step 5: Commit**

```bash
git add src/cybersauce/pipeline/mdx_body.py tests/test_mdx_body.py
git commit -m "feat(mdx): convert one-liners in the body converter"
```

---

### Task 3: Story-block conversion

**Files:**
- Modify: `src/cybersauce/pipeline/mdx_body.py`
- Test: `tests/test_mdx_body.py`

**Interfaces:**
- Consumes: `render_body`, `_convert_inline` (Tasks 1–2).
- Produces: `render_body` now converts multi-line story blocks. The headline links to the block's 📄 Source URL, else its 📎 Coverage URL, else becomes bold-unlinked; a `↑ UPDATE |` block keeps an `UPDATE: ` prefix; inline `` `CVE…` `` codes are kept; the TLDR becomes its own line; each `• detail` becomes `  - detail`; the trailing 📄/📎/👁 links line has its tokens converted.

- [ ] **Step 1: Write the failing test**

Append to `tests/test_mdx_body.py`:

```python
ENRICHED_BLOCK = (
    "🔓 *CVEs & KEV*\n"
    "🔥 9 | *Critical RCE in WidgetServer* `CVE-2026-1234`\n"
    "CVE-2026-1234 (CVSS 9.8) allows unauthenticated RCE. Patch now.\n"
    "• Who: internet-exposed deployments\n"
    "• How: crafted request, no auth\n"
    "📄 <https://vendor.example/adv|Source: vendor.example> · 📎 <https://news.example/x|Coverage: news.example> · 👁 via Feed A, Feed B"
)


def test_story_block_headline_links_to_source_url():
    out = mdx_body.render_body(ENRICHED_BLOCK)
    assert "- [Critical RCE in WidgetServer](https://vendor.example/adv) `CVE-2026-1234`" in out


def test_story_block_tldr_and_bullets():
    out = mdx_body.render_body(ENRICHED_BLOCK)
    assert "CVE-2026-1234 (CVSS 9.8) allows unauthenticated RCE. Patch now." in out
    assert "  - Who: internet-exposed deployments" in out
    assert "  - How: crafted request, no auth" in out


def test_story_block_links_line_converted():
    out = mdx_body.render_body(ENRICHED_BLOCK)
    assert "📄 [Source: vendor.example](https://vendor.example/adv) · 📎 [Coverage: news.example](https://news.example/x) · 👁 via Feed A, Feed B" in out


def test_story_block_falls_back_to_coverage_when_no_source():
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "🚨 7 | *Only coverage here*\n"
        "A summary sentence.\n"
        "📎 <https://news.example/y|Coverage: news.example> · 👁 via Feed C"
    )
    out = mdx_body.render_body(report)
    assert "- [Only coverage here](https://news.example/y)" in out


def test_story_block_bold_unlinked_when_no_urls():
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "⚠️ 5 | *No links at all*\n"
        "A summary sentence.\n"
        "👁 via Feed D"
    )
    out = mdx_body.render_body(report)
    assert "- **No links at all**" in out


def test_story_block_update_prefix_kept():
    report = (
        "🚨 *ACTIVE EXPLOITATION*\n"
        "↑ UPDATE | 🚨 8 | *Situation evolves*\n"
        "New detail emerged.\n"
        "📄 <https://vendor.example/u|Source: vendor.example> · 👁 via Feed E"
    )
    out = mdx_body.render_body(report)
    assert "- UPDATE: [Situation evolves](https://vendor.example/u)" in out
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_mdx_body.py -k story_block -v`
Expected: FAIL — story headline lines currently render via the generic path as `- 🔥 9 | **Critical RCE in WidgetServer** …`.

- [ ] **Step 3: Write minimal implementation**

In `src/cybersauce/pipeline/mdx_body.py`, add patterns near the others:

```python
# --- story block -------------------------------------------------------------
_TIER_EMOJI = r"(?:🔥|🚨|⚠️|📌)"  # alternation, not a char class (see plan)
_STORY_HEADLINE_RE = re.compile(rf"^(↑ UPDATE \| )?{_TIER_EMOJI} \d+ \| \*(.+?)\*(.*)$")
_LINKS_LINE_RE = re.compile(r"^(?:📄|📎|👁)")
_SOURCE_URL_RE = re.compile(r"📄 <([^<>\s|]+)\|")
_COVERAGE_URL_RE = re.compile(r"📎 <([^<>\s|]+)\|")
```

Add the block emitter function:

```python
def _extract_block_urls(links_line: str) -> tuple[str | None, str | None]:
    s = _SOURCE_URL_RE.search(links_line)
    c = _COVERAGE_URL_RE.search(links_line)
    return (s.group(1) if s else None, c.group(1) if c else None)


def _emit_story_block(lines: list[str], i: int, out: list[str]) -> int:
    m = _STORY_HEADLINE_RE.match(lines[i])
    update, headline, trailing = m.group(1), m.group(2), m.group(3)
    i += 1
    body_lines: list[str] = []
    links_line: str | None = None
    while i < len(lines):
        ln = lines[i]
        if _LINKS_LINE_RE.match(ln):
            links_line = ln
            i += 1
            break
        if not ln.strip() or _SECTION_HEADER_RE.match(ln) or _STORY_HEADLINE_RE.match(ln):
            break  # malformed block: stop before consuming the next unit
        body_lines.append(ln)
        i += 1

    src_url, cov_url = _extract_block_urls(links_line) if links_line else (None, None)
    url = src_url or cov_url
    head = mdx._unescape_mrkdwn(headline)
    prefix = "UPDATE: " if update else ""
    first = f"- {prefix}[{head}]({url})" if url else f"- {prefix}**{head}**"
    if trailing:
        first += trailing  # e.g. " `CVE-2026-1234`"
    out.append(first)
    for b in body_lines:
        if b.startswith("• "):
            out.append("  - " + _convert_inline(b[2:]))
        else:
            out.append(_convert_inline(b))
    if links_line:
        out.append(_convert_inline(links_line))
    return i
```

In `render_body`, insert this branch immediately AFTER the section-header branch and BEFORE the one-liner branch:

```python
        if _STORY_HEADLINE_RE.match(ln):
            i = _emit_story_block(lines, i, out)
            out.append("")
            continue
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python -m pytest tests/test_mdx_body.py -v`
Expected: PASS (16 passed).

- [ ] **Step 5: Commit**

```bash
git add src/cybersauce/pipeline/mdx_body.py tests/test_mdx_body.py
git commit -m "feat(mdx): convert multi-line story blocks in the body converter"
```

---

### Task 4: Integration — frontmatter-only LLM, worker wiring, prompt, regression & round-trip

**Files:**
- Modify: `src/cybersauce/pipeline/mdx.py`
- Modify: `src/cybersauce/workers/report.py:362-371` (dry-run) and `:445-450` (`_publish_mdx`)
- Modify: `prompts/mdx.md`
- Modify: `tests/test_mdx.py`
- Test: `tests/test_mdx_body.py` (regression + round-trip)

**Interfaces:**
- Consumes: `mdx_body.render_body` (Tasks 1–3); existing `render.story_block`, `cve.build_roundup`.
- Produces: `mdx.generate_frontmatter(report, config, date_iso) -> str`; `mdx.repair_frontmatter(text, source_report="") -> str`; `mdx.FRONTMATTER_MAX_TOKENS`. `mdx.generate` and `mdx.repair` are removed. `validate` is unchanged.

- [ ] **Step 1: Write the failing regression + round-trip tests**

Append to `tests/test_mdx_body.py`:

```python
from datetime import datetime, timezone

from cybersauce.pipeline import cve, mdx, render


def test_long_roundup_renders_every_cve_no_truncation():
    """The 2026-08-15 bug: a long roundup overran the LLM token cap and the
    body truncated mid-URL. The deterministic converter must emit every CVE."""
    entries = [
        cve.CveInfo(
            cve_id=f"CVE-2026-730{n:02d}", cvss=9.4, kev=False,
            vendor="SiYuan", product="", title="stored XSS",
            link=f"https://cve.example.com/CVE-2026-730{n:02d}",
        )
        for n in range(16)
    ]
    roundup = cve.build_roundup(entries, rollup_threshold=100)  # no rollup
    report = "🔓 *CVEs & KEV*\n" + roundup
    out = mdx_body.render_body(report)
    for n in range(16):
        assert f"CVE-2026-730{n:02d}" in out


def test_round_trip_body_passes_validate():
    """A body built from real render primitives, wrapped in stub frontmatter,
    must pass the unchanged validate()."""
    date = "2026-08-15T15:00:00Z"
    entries = [cve.CveInfo(
        cve_id="CVE-2026-0001", cvss=9.9, kev=True, vendor="Acme", product="Widget",
        title="heap overflow", link="https://cve.example.com/CVE-2026-0001")]
    report = "🔓 *CVEs & KEV*\n" + cve.build_roundup(entries)
    body = mdx_body.render_body(report)
    front = (
        "---\n"
        'title: "Acme Widget heap overflow"\n'
        'excerpt: "A CVSS 9.9 heap overflow in Acme Widget headlines this run."\n'
        f'date: "{date}"\n'
        'top_category: "Vulnerabilities & CVEs"\n'
        "---"
    )
    mdx.validate(front + "\n\n" + body, date, report)  # must not raise
```

Check `cve.CveInfo`'s real field names first: `python -c "from cybersauce.pipeline import cve; import inspect; print(inspect.signature(cve.CveInfo))"` and adjust the constructor calls above to match (the dataclass is defined in `src/cybersauce/pipeline/cve.py`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m pytest tests/test_mdx_body.py -k "long_roundup or round_trip" -v`
Expected: `test_long_roundup…` PASSES already (converter is done); `test_round_trip…` PASSES too if field names are correct. If either errors on `CveInfo` fields, fix the constructor to match the real dataclass, then both pass. (These lock in behavior; they are the acceptance gate for the split.)

- [ ] **Step 3: Refactor `mdx.py` — frontmatter-only generation**

In `src/cybersauce/pipeline/mdx.py`:

Replace the `generate` function and the `REASONING_MAX_TOKENS` block with:

```python
# Reasoning budget for the frontmatter call. Its model override may be a
# reasoning model; frontmatter conversion does not need deep reasoning.
REASONING_MAX_TOKENS = 1000
# The frontmatter is a few hundred tokens; this cap makes truncation of the
# LLM output impossible while leaving ample headroom.
FRONTMATTER_MAX_TOKENS = 1500


def generate_frontmatter(report: str, config: Config, date_iso: str) -> str:
    prompt = build_prompt(load_template(config.root), report, date_iso)
    try:
        return synthesize(
            prompt,
            config,
            model=config.mdx.get("model"),
            max_tokens=FRONTMATTER_MAX_TOKENS,
            reasoning={"max_tokens": REASONING_MAX_TOKENS},
        )
    except EmptyResponseError as e:
        print(
            f"MDX frontmatter empty, retrying on {config.model}: {e}",
            file=sys.stderr,
        )
        return synthesize(prompt, config, max_tokens=FRONTMATTER_MAX_TOKENS)
```

Replace `repair` with `repair_frontmatter` (drop all body-escaping; keep only the title fit / generic-title fallback):

```python
def repair_frontmatter(text: str, source_report: str = "") -> str:
    r"""Deterministic fixes for LLM frontmatter slips that validate() would
    reject: an over-long title is cut at a word boundary; a
    generic/timestamped title is replaced with top_stories[0]'s title, or the
    highest-impact headline from source_report when top_stories is unusable.
    Body escaping now lives in mdx_body.render_body, so this touches only the
    frontmatter title line."""
    def fit(match: re.Match) -> str:
        title = match.group(2)
        if _is_generic_title(title):
            top_story = _TOP_STORY_TITLE_RE.search(text)
            if top_story:
                title = top_story.group(1)
            else:
                fallback = _best_report_headline(source_report)
                if fallback:
                    title = fallback
        return f"{match.group(1)}{_fit_title(title)}{match.group(3)}"

    return _TITLE_LINE_RE.sub(fit, text, count=1)
```

Delete the now-unused `_split_front_body` function (it was only called by the old `repair`). Keep `_escape_body`, `_unescape_mrkdwn`, `_UNESCAPED_LT_RE`, `_UNESCAPED_BRACE_RE` — `mdx_body` imports them.

- [ ] **Step 4: Wire the worker to the two-stage flow**

In `src/cybersauce/workers/report.py`, add to the imports (find the existing `from cybersauce.pipeline import …` group):

```python
from cybersauce.pipeline import mdx_body
```

Replace the dry-run block (currently `content = mdx.validate(mdx.repair(mdx.strip_fences(mdx.generate(report, config, date_iso)), report), date_iso, report)`) with:

```python
                date_iso = mdx.date_iso_for(now)
                front = mdx.repair_frontmatter(
                    mdx.strip_fences(mdx.generate_frontmatter(report, config, date_iso)),
                    report,
                )
                content = mdx.validate(
                    front + "\n\n" + mdx_body.render_body(report), date_iso, report
                )
```

Replace the `_publish_mdx` block (currently `raw = mdx.generate(...)` then `content = mdx.validate(mdx.repair(mdx.strip_fences(raw), report_text), date_iso, report_text)`) with:

```python
        date_iso = mdx.date_iso_for(now)
        front = mdx.repair_frontmatter(
            mdx.strip_fences(mdx.generate_frontmatter(report_text, config, date_iso)),
            report_text,
        )
        content = mdx.validate(
            front + "\n\n" + mdx_body.render_body(report_text), date_iso, report_text
        )
```

- [ ] **Step 5: Rewrite the prompt to emit frontmatter only**

Replace `prompts/mdx.md` with:

````markdown
You are CyberSauce Intel. A Slack digest you wrote was just posted. From the source report in the user message, produce ONLY the YAML frontmatter for the digest feed's MDX file on example.com. The Markdown body is generated separately — do not write it.

OUTPUT: the YAML frontmatter between `---` delimiters and NOTHING else. Start your response with the first `---` line; end it with the closing `---` line. No body, no code fences, no commentary.

RULES (a malformed file blocks the site deploy — follow exactly):

1. Choose the SINGLE most impactful story in this report. Weigh, in order:
   1. Reach — how many people or organizations are affected.
   2. Severity at a widely-used target — a serious flaw in a widely-deployed product or vendor outweighs a narrower one, even at a higher CVSS score.
   3. Recency — it must be genuinely new in this run.

2. Fields, in this order, and no others:
   - `title`: the top story's headline, in double quotes, MAX 70 CHARACTERS — this limit is hard. Use the headline verbatim when it fits; if longer, rewrite it faithfully to fit (drop counts, subclauses, or vendor suffixes — no ellipsis, no truncation mid-word). Never a generic label like "CyberSauce Intel — <timestamp>", never a leading date or time.
   - `excerpt`: a plain-text teaser for the whole digest, in double quotes, max 160 characters. No markdown, no links.
   - `date`: exactly "{date_iso}" — copy it verbatim, INCLUDING the double quotes.
   - `top_category`: the category of the top story's section, in double quotes, copied EXACTLY (source section header → category key):
     - ACTIVE EXPLOITATION → "Active Exploits & Incidents"
     - BREACHES & INCIDENTS → "Active Exploits & Incidents"
     - CVEs & KEV → "Vulnerabilities & CVEs"
     - RESEARCH & DEEP DIVES → "Threat Research & Deep Dives"
     - ADVISORIES → "Vendor Bulletins & Advisories"
     - UNDER-REPORTED → "Lesser-Known / Under-Reported"
   - `top_stories`: 2–5 entries, the most important stories across the whole report, TOP STORY FIRST. Each entry:
     - `title`: the story's headline, in double quotes.
     - `url`: the story's link, in double quotes — prefer the block's 📄 Source URL; if the block has no Source line, use its 📎 Coverage URL. ONLY use a URL that appears exactly in the source report. NEVER invent a URL; if the block has neither, omit the `url` line.
     - `summary`: one plain-text sentence of context, in double quotes. No markdown, no links, no angle brackets.
   Do not include `description` or `draft`.

SHAPE EXAMPLE (structure only — do not copy its content):

---
title: "Critical RCE in WidgetServer under active exploitation"
excerpt: "A CVSS 9.8 WidgetServer RCE headlines this run, alongside two vendor advisories."
date: "2026-05-24T20:03:21Z"
top_category: "Active Exploits & Incidents"
top_stories:
  - title: "Critical RCE in WidgetServer under active exploitation"
    url: "https://vendor.example.com/advisory"
    summary: "CVE-2026-1234 allows unauthenticated remote code execution and is being exploited in the wild."
  - title: "Headline with no known source link"
    summary: "One plain-text sentence of context."
---
---USER---
SOURCE REPORT (Slack mrkdwn):
{report}
````

- [ ] **Step 6: Update `tests/test_mdx.py` for the renamed API**

In `tests/test_mdx.py`:

1. Rename every `mdx.repair(` call to `mdx.repair_frontmatter(`.
2. Rename the three `generate` tests to call `mdx.generate_frontmatter` and monkeypatch as before; update the `max_tokens` expectation where asserted to `mdx.FRONTMATTER_MAX_TOKENS` (add `max_tokens` capture in the fake if not already present). The fake signature stays `def fake_synthesize(prompt, config, model=None, max_tokens=None, reasoning=None)`.
3. Delete the body-escaping repair tests — this behavior moved to `tests/test_mdx_body.py`: `test_repair_escapes_unescaped_lt_in_body`, `test_repair_escapes_unescaped_braces_in_body`, `test_repair_does_not_double_escape`.
4. In `test_repair_still_fits_overlong_title_alongside_escaping`: drop the escaping half — keep the title-fit assertion, remove the `marimo < 0.23.15` insertion and the final `r"marimo \< 0.23.15" in out` assertion; assert the fitted title via `re.search(r'^title: "(.*)"$', mdx.repair_frontmatter(text), re.M)`.
5. `test_repair_never_escapes_frontmatter`: keep, calling `mdx.repair_frontmatter`; it already asserts the frontmatter `<` survives (repair_frontmatter never touches the body).
6. The `validate`-based tests (GOOD_MDX) are unchanged — `validate` is untouched.

- [ ] **Step 7: Run the full suite**

Run: `python -m pytest tests/test_mdx.py tests/test_mdx_body.py tests/test_report.py tests/test_render.py tests/test_cve.py -v`
Expected: PASS. Then run the whole suite: `python -m pytest -q` — expected: all pass (no references to the removed `mdx.generate`/`mdx.repair` remain).

- [ ] **Step 8: Commit**

```bash
git add src/cybersauce/pipeline/mdx.py src/cybersauce/workers/report.py prompts/mdx.md tests/test_mdx.py tests/test_mdx_body.py
git commit -m "feat(mdx): split frontmatter (LLM) from body (deterministic)

The MDX digest was written by one token-capped LLM completion; a long CVE
roundup overran max_tokens and the body truncated mid-line while synthesize()
only guarded empty (not truncated) responses. The LLM now emits only the
bounded frontmatter and mdx_body.render_body converts the posted Slack report
into the body deterministically, so the roundup can no longer truncate."
```

---

## Self-Review

**Spec coverage:**
- Two-stage split (LLM frontmatter + deterministic body) → Tasks 1–4. ✓
- Body parsed from posted report → `render_body(report)`, Tasks 1–3. ✓
- New module `mdx_body.py` with the specified state machine (frame, headers, story blocks, roundup, one-liners, backfill, line-level conversions, escaping) → Tasks 1–3. ✓
- Anti-fabrication structural for body; frontmatter URLs still checked → `validate` unchanged (Task 4), round-trip test. ✓
- `generate_frontmatter` with reduced `max_tokens`; empty-response retry preserved → Task 4 Step 3. ✓
- `repair` splits into `repair_frontmatter`; body escaping moves to converter → Task 4 Step 3, Task 1 (`_escape_body` in `render_body`). ✓
- `validate` unchanged → Task 4. ✓
- Worker both call sites → Task 4 Step 4. ✓
- Prompt strips body rules → Task 4 Step 5. ✓
- Tests: new suite, round-trip, 16-CVE regression, test_mdx.py refactor → Tasks 1–4. ✓
- Out of scope (deterministic frontmatter, `finish_reason` guard) → not included. ✓

**Placeholder scan:** No TBD/TODO; all code steps show complete code. The single lookup ("check `CveInfo` field names") is an explicit verification command with a concrete adjustment instruction, not a placeholder.

**Type consistency:** `render_body(report: str) -> str`, `_convert_inline(str) -> str`, `_emit_story_block(lines, i, out) -> int`, `generate_frontmatter(report, config, date_iso) -> str`, `repair_frontmatter(text, source_report="") -> str`, `FRONTMATTER_MAX_TOKENS` — used consistently across tasks and the worker wiring. Tier-emoji alternation constraint applied in `_STORY_HEADLINE_RE`. Import direction (`mdx_body` → `mdx`/`render`, never reverse) honored.
