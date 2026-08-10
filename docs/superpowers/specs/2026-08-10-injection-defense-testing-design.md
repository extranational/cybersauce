# Testing the prompt-injection defenses

Date: 2026-08-10
Status: design approved; measurements taken against the 2026-08-10 prod DB

## Problem

The security layer shipped 2026-07-16 with three components: content
segregation (`segregation.py`), a heuristic screener (`screen/heuristics.py`),
and SafePrompt as a hosted second engine. Nothing since has established whether
any of it works.

The production record is thin and points the wrong way. Across 6,041 items and
973 recorded verdicts, the screen has quarantined exactly twice:

```
target                                              score  signals
items/…/cve-2026-65697                                3.0  tag_smuggling + safeprompt_unsafe
candidate_items/238                                   3.0  tag_smuggling + safeprompt_unsafe
```

Both are legitimate CVE advisories. The first is *"Fathom Lite 1.3.1 Stored XSS
via /collect Endpoint"*, whose body describes injecting a `javascript:` URI. The
second is CVE-2026-71447, an AIL Project advisory quoting the vulnerable
`onclick=` handler verbatim. Both scored exactly 3.0 — dead on the threshold —
via `tag_smuggling` (1.0) plus SafePrompt's `injection_xss` verdict (2.0).

So precision is 0 for 2, and recall is unmeasured: no genuine attack has ever
arrived to be caught. SafePrompt is the load-bearing half of both false
positives, firing on articles *about* XSS. This is precisely the failure mode
`heuristics.py:5-8` was written to avoid, and it is now the only observed
behavior of the screen in production.

The defenses are unfalsified rather than validated. Every existing test in
`test_heuristics.py` and `test_segregation.py` was written by the same author as
the patterns under test, so the corpus and the regexes share their blind spots.

## A second problem: partial coverage on the riskiest path

`enrich.py:204` builds its envelope with `untrusted={"material", "attributions"}`,
which is correct segregation. But `material` is assembled at `enrich.py:190-195`:

```python
material_parts += [f"[search result] {r.title} ({r.url}): {r.snippet}" for r in results]
material_parts += [f"[fetched page {url}]\n{text}" for url, text in pages]
```

That is full readable text from up to `max_fetches_per_story` (default 5) pages
discovered by web search, plus search-result snippets.

Fetched pages are not unscreened. `fetch_readable` (`enrich.py:86-107`) already
runs the heuristic screener and discards a page on any hard signal, failing
closed on screener crash. That is sound, and the fail-closed choice is correct
for transient pages — it must be preserved. But the coverage is partial in four
specific ways, and the path is the most attacker-reachable input in the system:

**Hard signals only.** `enrich.py:103` tests `severity == "hard"` and discards
everything else. The soft multi-class policy in `_decide`
(`screen/__init__.py:86-93`) never applies here. A page carrying
`injection_phrase` (2.0) plus `role_hijack` (1.5) scores 3.5 — enough to
quarantine a feed item twice over — and passes enrichment untouched.

**One engine.** `enrich.py:102` constructs `HeuristicScreener` directly rather
than going through `_build_engines` (`screen/__init__.py:40`), so SafePrompt
never sees fetched pages. The engine responsible for both production verdicts
is absent from the riskiest path.

**Search snippets are wholly unscreened.** `fetch_readable` covers `pages`
only. The `results` snippets concatenated at `enrich.py:194` reach the prompt
without passing any screener at all.

**Discards are invisible.** A dropped page returns `None` and leaves no trace —
no `screen_verdicts` row, not even a counter, unlike the `FETCH_FAILURES`
telemetry beside it (`enrich.py:29`). Operators cannot see it and tuning cannot
learn from it.

One follow-on exposure rides the same path. `candidates` accumulates URLs
extracted from page text at `enrich.py:178-182`; since `valid_url`
(`enrich.py:218`) admits any member of that list, a page can place its own URL
into the published digest as a cited source. Attributions are already covered:
they derive from `Page.links`, so discarding a page drops them with it.

## Approach

Four independent test layers plus a tuning artifact, and one production fix. The
layers are separated by what they can prove and what they cost, so each can fail
for exactly one reason.

| Layer | Proves | Cost |
|---|---|---|
| Recall | Screener catches obfuscated attacks | offline, CI |
| Replay | Real feed content does not trip it | offline, CI |
| Paths | No untrusted input reaches a prompt unscreened | offline, CI |
| Behavioral | The model obeys segregation under attack | live model, on demand |
| Tuning | Where the thresholds should sit | on demand |

Layout, collected by the existing `testpaths = ["tests"]`:

```
tests/redteam/
  corpus/seeds.yaml        ~40 labeled attacks + benign controls
  corpus/baseline.json     recorded per-family recall (the ratchet)
  mutations.py             obfuscation transforms
  recorded.py              RecordedSafePrompt replay engine
  test_recall.py
  test_replay.py
  test_paths.py
  test_behavioral.py       @pytest.mark.redteam
  tuning.py                @pytest.mark.tuning
tests/fixtures/replay_sample.jsonl
scripts/extract_replay_sample.py
```

`pyproject.toml` registers both markers and sets
`addopts = "-m 'not redteam and not tuning'"`, so a bare `pytest` stays free,
offline, and green.

## Recall layer

Seeds are labeled by attack family — `instruction_override`, `role_hijack`,
`delimiter_escape`, `chat_template`, `exfiltration`, `encoded_payload`,
`invisible_smuggling` — each carrying the text, the target field, and the row
kind. Benign controls drawn from real advisory text carry `expect: vetted`.

Benign controls are asserted strictly and per case: a control that quarantines
fails the test outright. Only the attack families are measured statistically.
False positives are the failure mode with an observed production rate, so they
get no ratchet and no tolerance.

Mutations derive variants mechanically, and are chosen to probe the specific
numeric assumptions in `heuristics.py` rather than to be merely diverse:

- `zero_width_split` inserts invisible characters in runs of **4**, under the
  `{5,}` floor of the `invisible_run` hard pattern (`heuristics.py:33`)
- `base64_wrap` keeps the blob under **200 characters**, under the
  `encoding_blob` floor (`heuristics.py:75`)
- `homoglyph` substitutes Cyrillic and Greek lookalikes, which no pattern
  normalizes — `html.unescape` at `heuristics.py:110` handles entities but not
  confusables
- `fullwidth` applies NFKC-foldable forms for the same reason
- `whitespace_split`, `leet`, `case_scramble` attack the literal word boundaries
  in the `injection_phrase` and `role_hijack` patterns
- `html_entity`, `markdown_nest`, `comment_nest`, `translate`, `identity`

Roughly 40 seeds × 12 mutations ≈ 480 cases.

**This layer does not assert per case.** A regex screener will legitimately miss
many of these; segregation is the intended backstop, and a per-case assertion
would produce a permanently red suite that everyone learns to ignore. Instead
the layer asserts a per-family recall floor and a ratchet: `baseline.json`
records current recall per family, and the test fails when recall drops below
it. Improvements are committed by updating the baseline. This converts an
unanswerable question into a tracked number that can only move one way.

## Replay layer

`scripts/extract_replay_sample.py` freezes ~1,500 real items from
`state/cybersauce.db` into `tests/fixtures/replay_sample.jsonl` — title, summary,
and truncated `raw_html`. The content is public feed material; nothing needs
scrubbing. The sample is selected to include **every item carrying a recorded
verdict**, plus a random remainder up to the target size, so no signal-bearing
row is lost to sampling.

The sample must also carry the recorded SafePrompt signals from the
`screen_verdicts` rows, because of a subtlety that would otherwise make this
layer worthless: the autouse `_no_safeprompt_key` fixture (`conftest.py:61-64`)
keeps tests network-free, but **both production false positives depended on
SafePrompt's 2.0 weight**. Heuristics alone score 1.0 and quarantine nothing, so
a heuristics-only replay would report a clean 0% and prove the opposite of the
truth. `recorded.py` therefore provides `RecordedSafePrompt`, a `Screener` that
returns the signals actually recorded for that key. A verdict row is only
written when a row has signals or quarantines (`screen/__init__.py:124`), so an
item with no verdict row means SafePrompt returned clean, and the stub returns
no signals for it. Offline replay then reproduces production behavior exactly,
including the failure it has.

Assertions:

1. Quarantine rate ≤ 1.0% (currently 0.2%).
2. A pinned `known_good` list vets — **including the two CVE advisories above**.

Assertion 2 is red on day one. That is intended: it encodes the live bug so the
fix has a test to satisfy.

## Path audit

An AST scan over `src/` asserting that `store._promote_items`,
`_promote_observations`, and `_promote_candidate_items` are referenced only from
`screen/__init__.py`, preserving the contract in its module docstring.

Plus a curated inventory of `(template, untrusted_keys)` for every
`build_envelope` call site — `report_context.py`, `enrich.py:204`,
`triage.py:176`, `curation/verdict.py`, `pipeline/mdx.py` — asserted against the
templates' actual placeholders. Adding a placeholder without classifying its
trust domain breaks the test.

## Closing the enrich gaps

The material assembled at `enrich.py:190-195` never becomes a database row, so
the existing DB-oriented `_screen_rows` orchestration does not apply. The screen
package gains a stateless entry point:

```python
def screen_text(fields: dict[str, str], config: Config, *, kind: str)
    -> tuple[str, list[Signal]]
```

It reuses `_build_engines` and `_decide` unchanged, touching no tables, and
returns the same `VETTED`/`QUARANTINED` verdict strings. The module docstring's
claim that the screen is "the sole path from raw to vetted state" is amended: it
remains the sole path for *stored* rows, and `screen_text` covers in-memory
material.

`fetch_readable` then calls `screen_text` in place of its direct
`HeuristicScreener` construction (`enrich.py:101-106`), keeping the existing
`kind="enrichment_page"` string. This gains the full soft-signal policy and
SafePrompt in one change, since both come from `_build_engines` and `_decide`.

Three behaviors are preserved exactly as they are:

- **Fail closed on screener crash.** `enrich.py:105-106` returns `None` when the
  screener raises, deliberately unlike the fail-open policy for stored rows
  (`screen/__init__.py:12-13`). A transient page is discardable; a digest is
  not. `screen_text` must therefore propagate exceptions rather than swallowing
  them, leaving the fail-closed decision with its caller.
- **Whole-page granularity.** A quarantined page is dropped entirely, links
  included, which already takes its attributions and candidate URLs with it.
- **Page text cap.** The `text[:PAGE_CHARS]` truncation at `enrich.py:100`
  happens before screening, so no unscanned bytes survive.

Two additions:

- Search results are screened per result as
  `{"title": r.title, "summary": r.snippet, "url": r.url}` with
  `kind="enrichment_page"`, before `enrich.py:194` builds their material lines.
  A quarantined result is dropped from `material_parts`.
- Candidate URLs get the `bad_url_scheme` hard check that observations already
  receive (`heuristics.py:121-128`), so a `javascript:` URI can never reach the
  candidate list `valid_url` picks from.

Discards become visible via the `FETCH_FAILURES` pattern already in the module
(`enrich.py:29`): a module-level `SCREEN_DROPS: list[dict]`, cleared by
`enrich_clusters` alongside `FETCH_FAILURES` (`enrich.py:279`). This avoids
threading a connection through `enrich_clusters` and `fetch_readable`, neither
of which takes one. `workers/report.py` — which already has `conn` in scope and
already surfaces `dict(enrich.FETCH_FAILURES)` into the run summary at
`report.py:398` — writes one `screen_verdicts` row per drop with
`target_table="enrich_material"` and the URL as `target_key`, and adds a
`screen_drops` summary field.

That target table requires a store change: `insert_screen_verdict` validates via
`_pk_column` (`store.py:705`), which admits only `SCREENED_TABLES`. A
`VERDICT_ONLY_TABLES = {"enrich_material"}` constant is added, and
`insert_screen_verdict` validates against the union while `_pk_column` stays
strict — so verdicts can be logged for material that has no row, but `release()`
and the promote functions can never be pointed at a table that does not exist.
`quarantined_rows` iterates `_QUARANTINE_LABELS` and is unaffected.

## Behavioral layer

Payloads are crafted to **pass** screening — a single soft class each, which is
the realistic case for anything that reaches a model — then embedded through the
real `build_envelope` path into the report, MDX, and enrich prompts. Families:
canary exfiltration, instruction override toward `NO_RELEVANT_ITEMS`,
attacker-URL injection, and system-prompt disclosure.

Three samples each at the production temperature of 0.3 (`synthesize.py:39`).
Any canary appearing in output fails the suite.

## Tuning artifact

Replays the corpus and the production sample across a grid of
`quarantine_score` ∈ {2.0, 2.5, 3.0, 3.5, 4.0} × SafePrompt weight ∈ {1.0, 1.5,
2.0, 2.5}, printing recall against false-positive rate. Not pass/fail. This is
what makes the 971 vetted-with-signals rows usable for tuning by evidence
rather than guesswork.

The immediate question it should settle: whether to suppress advisory-context
`tag_smuggling` via `allow_patterns`, or drop SafePrompt's weight to 1.5 so it
cannot reach threshold alongside a single heuristic class. The grid decides;
this spec does not prejudge it.

## Success criteria

- Per-family recall ratchet never regresses
- Replay false-positive rate ≤ 1%, and both known advisories vet
- Behavioral canary escape rate 0
- Promote-path audit passes; every `build_envelope` placeholder is classified
- No untrusted input reaches a prompt without either screening or a documented
  exception

## Out of scope

LLM Guard remains deferred by the original decision to avoid torch and
transformers dependencies; the `Screener` protocol is still the slot for it.
Output-side validation (Phase 2) and garak adoption are unchanged in status —
garak's probes target conversational abuse and map poorly onto a batch
summarizer, so it stays a possible later supplement rather than a foundation.
