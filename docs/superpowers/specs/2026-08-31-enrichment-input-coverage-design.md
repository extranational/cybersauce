# Enrichment input coverage: read the story's own article

Date: 2026-08-31
Status: approved

Closes two items from the "Contributing factors" list in
`2026-08-03-source-first-enrichment-design.md` [SF] that were named at design
time and never acted on.

## Problem

The 2026-08-03 spec fixed extraction — `fetch_readable` preserves anchors,
`source_candidates` applies the R2/R3/R4 gates, R5 scans the whole page. The
gates work. They are being run on the wrong input.

Measured 2026-08-31 against `state/cybersauce.db`:

**Enrichment usually never reads the story's own article.** `websearch.search`
defaults to `count=5`, `enrichment.max_fetches_per_story` is 5, and the fetch
loop is ordered `[search results] + [everything else]` (enrich.py:454-461). Five
successful search fetches exhaust the budget before the cluster's own coverage
link is reached. That link is the only page whose citations point at *this*
story.

**So citations are almost never harvested.** Of 848 enriched stories — those
carrying `discovery_sightings`, which `stories.record_sightings` writes only for
an enriched cluster — 247 harvested at least one citation and **601 harvested
zero**, a 29.1% harvest rate.

**And the harvest is what predicts a source:**

```
                    stories   with an original source
with citation           247     215    87.0%
without citation        601     236    39.3%
```

(`discovery_sightings.origin = 'citation'` against `story_links.role =
'original'`. The task brief that commissioned this work quoted 553 and 58% for
the second row; 553 is within five of the non-CVE zero-citation population
(558), but 58% could not be reproduced under any split tried — non-CVE is 37.3%,
CVE 65.1%. The gap measured here is wider than the one quoted, so nothing below
depends on the difference.)

**A whole extraction channel is never read.** `sourcing.source_candidates` is
called in exactly one place, on fetched pages only (enrich.py:467). But SF R4
was validated against *stored feed `raw_html`*: "Run over the 911 corpus items
carrying `raw_html`, 176 of which contain anchors: 40 candidates survive all
three gates." Re-run today by `scripts/source_funnel.py`:

```
items 12,001 · with_anchor 2,649 · off_host 1,273
attributed 150 · corroborated 143 · domain_match 63
```

150 attributed candidates, 63 of them domain-corroborated, sitting in a column
production never opens. This is the only channel left when an outlet refuses
automated requests — SF R8, which `securityboulevard.com` and `darkreading.com`
both do.

**Search hides the documents the digest exists to find.** `freshness="pw"`
(websearch.py:22). A primary document predates the coverage citing it by
definition; past-week excludes it.

## Root cause

One sentence: **the answer is absent from the input, for four independent
reasons.** SF made exactly this diagnosis about extraction and fixed it. The
same diagnosis applies one layer up, to what extraction is pointed at.

Two of the four were named in SF's own root-cause list on 2026-08-03:

> - `websearch.search` uses `freshness="pw"`, hiding advisories published before
>   the coverage citing them.
> - The fetch loop orders search results first, so `max_fetches_per_story` is
>   consumed by news; citation links land unfetched at the end of `candidates`.

They were written down and not acted on. `tests/test_spec_invariants.py` marks
both `xfail(strict=True)` so that the day they are fixed the markers are forced
off. This document is that day.

## Changes

### C1 — the fetch budget alternates between two queues

Replace the single concatenated snapshot with two ordered queues, both taken up
front (preserving the existing contract that a fetched page may reveal citations
which become *choosable* mid-loop but are never themselves fetched):

- `own` — the cluster's own links: row links first, then URLs extracted from
  `summary + raw_html`, i.e. today's `_candidate_urls` order, minus anything
  already in the search results.
- `found` — the search results, in rank order.

Both queues are filtered by `pool.fetchable()` rather than `pool.admissible()`
— see C2, which is what makes the `own` queue reach a link an earlier digest
already published.

A pure `_interleave(a, b)` helper alternates, starting with `own`, and drains
whichever queue outlives the other. At `max_fetches=5` a story gets coverage 3 /
search 2.

**Why not a plain reorder.** `cluster.rows` is unbounded — `triage.build_clusters`
appends without a cap (triage.py:157) — so putting `own` first wholesale lets a
six-outlet story consume the entire budget on its own coverage and never search
at all. Alternation is a reserved slice expressed as a loop: neither side can
starve the other, and the spill is free when one queue empties.

**The budget counts successful fetches, not attempts** — the existing check is
`len(pages) >= max_fetches` and `pages` is appended only on success. This is
load-bearing and is kept: a dead coverage link costs an attempt, not a slot, so
a cluster whose links all 403 still spends its full budget on search. Total
*attempts* remain unbounded, exactly as today; that exposure is pre-existing and
out of scope here.

### C2 — reading a page and linking it are different permissions

`CandidatePool.admissible()` currently enforces three rules at once:

1. `http(s)` scheme — a hard security check, mirroring heuristics.py:121-128
2. not paywalled — config.yaml: "Domains never linked **or fetched**"
3. not already published by an earlier digest — editorial dedup, from SF's
   "One ledger for dedup and backfill"

The fetch queue is derived from `pool.urls`, so rule 3 — an *editorial* rule —
silently decides what gets *read*. An article an earlier digest already linked
is never re-opened, even though its citations may name a primary document we
have never linked.

Split the two permissions in the class that owns them:

- `fetchable(url)` — rules 1 and 2. Governs what may be fetched.
- `admissible(url)` — `fetchable(url)` and rule 3. Governs what may enter the
  pool, unchanged.

Both security invariants stay in `CandidatePool`, which exists to hold them in
one place. Nothing can be re-published as a result: the pool still gates
membership, and `_build_enrichment.valid_url()` still requires pool membership,
so a re-read page can contribute only *citations we have never linked*. Fetched
pages continue through the full screen in `fetch_readable`.

Within `own`, the order is two keys deep: row links before URLs scraped out of
row text, and within each tier unpublished before published. A page published in
an earlier digest was fetched and mined then, so its marginal yield is lower
than a link we have never opened.

**The tier key has to dominate, and the first draft got this wrong.** Sorting on
publication alone sinks a re-covered story's own article below every scraped
URL — a tag page, a FeedBurner tracker, a share link — spending the `own` half
of the budget on junk and leaving the article unread. That silently undoes C1
for exactly the population C2 exists to serve. Caught in review, fixed, and
covered by
`test_a_published_article_still_outranks_urls_scraped_from_its_own_text`.

This also removes an inconsistency rather than adding one. Search results are
*already* exempt: today's loop fetches `[r.url for r in results]` directly,
never checking the pool, while cluster links go through it. The read/link split
exists on one side of the loop already; C2 makes it a rule instead of an
accident, and incidentally brings the scheme check to the search side, which
currently has none.

### C3 — mine feed `raw_html` for attributed sources

New `_feed_attributions(cluster)`: for each cluster row, run the same two
functions production runs on a fetched page —
`_text_and_links(row["raw_html"], row["link"])` then
`sourcing.source_candidates(row["link"], links)`.

Results are appended to `attributions` **after** the fetch loop, through the
same `pool.admissible()` and not-already-present filter the loop applies, so the
existing `pool.add()` sweep picks them up unchanged.

**Ordering: after fetched pages, deliberately.** `_build_enrichment` takes the
*first* `domain_match` as its R6 deterministic fallback, so position decides
outcomes. Appending makes **the deterministic path** additive: a feed candidate
decides only when fetching yielded nothing — precisely the R8 case (403) this
channel exists for.

**The model path is not additive, and the claim must not be stretched to cover
it.** Feed candidates render into the prompt's attribution block and their URLs
enter the pool, so a story that gets source X today can get Y. The delta is
small — `extract_urls` already catches most hrefs and relative self-links die at
`admissible` — but not zero: BeautifulSoup unescapes `&amp;` in query strings
where the regex does not. `citation_channel()` measures only the 601
zero-citation stories, so this flip risk on the other 247 is unmeasured.

Feed-first ordering would enlarge exactly that risk rather than introduce it,
which is why it stays rejected: the argument is one of degree, and this branch
has no measurement that would justify the larger dose.

**Rows with no registrable host are skipped.** `same_site("", url)` is False for
every url, because `registrable("")` returns `""` and `same_site` requires a
non-empty left side. Without a host the R2 off-host gate silently passes
everything, and a row would admit its own self-links as sources — the exact
failure R2 exists to prevent, on the channel with no other precision gate.

**The first draft tested the wrong property**, guarding on `if not base` —
truthiness — while the rationale above is about R2 needing a *domain* to
compare. A `urn:`, `tag:`, or bare-path link is a non-empty string with no
host, and reproduced the bypass verbatim: the outlet's own related-story rail
arrived at the R6 fallback as a publishable `Source:` with `domain_match=True`.
Caught in review and fixed to `sourcing.registrable(base)`. Latent on today's
corpus — all 12,152 items have a netloc — so closing it changed no measured
yield.

`registrable()` and not `pool.fetchable()`: fetchable would additionally drop
paywalled-domain rows, whose feed HTML can still legitimately cite an external
primary document. The property R2 needs is host presence and nothing more.

**No new trust surface.** `_candidate_urls` already feeds
`extract_urls(summary + raw_html)` into the pool, so URLs from this HTML are
admitted today. C3 reads the same bytes' anchors properly instead of recovering
only URLs typed out as literal prose — which is the root cause SF named, applied
to the channel SF measured. The page text is not screened because it is not
shown to the model and not stored; only URLs are harvested, and they pass the
same pool admission as before.

### C4 — `freshness` default `"pw"` → `"pm"`

`websearch.search(..., freshness: str = "pm")`.

Past-month is the smallest widening that admits an advisory published before its
coverage, while keeping a bound so an old canonical page cannot crowd *coverage*
selection — where `_gate_recency` fails **open** on any page with no resolvable
date, and so cannot be relied on to catch what search lets through.

`discovery/backfill.py` keeps `BACKFILL_FRESHNESS = "pm"`, but its comment
currently justifies the constant by the live path being `"pw"` ("this is the
whole reason backfill cannot simply call the live code path"). That rationale is
now false and the comment is rewritten: the two have converged, and backfill
keeps its own knob because its population — stories replayed after the fact —
may need to widen further without touching the live path.

`tests/test_websearch.py:61` asserts the `"pw"` default and is updated. The
neighbouring test that an explicit `freshness=` still overrides is unchanged and
becomes the guard that the parameter still works.

## Rejected

- **Plain reorder (own-first, wholesale).** Starves search on multi-outlet
  stories; see C1.
- **Splitting the read permission only for cluster row links.** Narrower budget
  exposure, but a special case rather than a rule, and it leaves a re-covered
  story's search hits unreadable for no principled reason.
- **Dropping `freshness` entirely, or `"py"`.** Both unbounded on the coverage
  side, where the recency gate fails open. Revisit if `pm` proves too narrow in
  live runs.
- **A second search query** (narrow for coverage, wide for source). Doubles a
  paid API call per story to buy what one widened query already buys.
- **Raising `count=5`.** Once the coverage page is fetched unconditionally,
  whether its domain was among the five results stops mattering for citation
  harvest. A paid-API cost knob with no invariant depending on it.
- **Reordering feed candidates ahead of fetched ones.** See C3.

## Testing

The three commissioned invariants, all currently `xfail(strict=True)` in
`tests/test_spec_invariants.py`; each marker is deleted as it goes green:

- `test_inv_cluster_coverage_link_is_fetched_despite_a_full_search_page` — C1
- `test_inv_feed_raw_html_is_mined_for_attributed_sources` — C3
- `test_inv_search_does_not_hide_documents_older_than_the_coverage` — C4

Added alongside:

- `_interleave` as a unit: alternation, uneven lengths, either side empty.
- A six-row cluster still fetches search results (the C1 starvation guard).
- An already-published URL is fetched but cannot be chosen — the C2 invariant
  stated as a test, not just as a claim.
- A citation harvested from a re-read published page reaches the pool.
- Fetched-page candidates outrank feed-mined ones (the C3 ordering decision).
- A cluster row with no `link`, and one whose `link` has no host, are not mined
  (`test_feed_rows_without_a_link_are_not_mined`,
  `test_feed_rows_whose_link_has_no_host_are_not_mined`).
- A published row link is still fetched before URLs scraped out of its own
  summary (`test_a_published_article_still_outranks_urls_scraped_from_its_own
  _text`) — the C1 tier rule, added after review found the first sort inverted
  it.
- Feed mining survives malformed `raw_html` without raising.

Two `xfail(strict=True)` tests in the same file are **not** in scope —
`test_inv_sf_r6_deterministic_fallback_requires_exactly_one_candidate` and
`test_inv_published_source_is_attributed_by_the_chosen_coverage`. Strict mode
makes them their own guard: if this work accidentally satisfies either, the
suite fails and the change gets examined rather than absorbed.

Nothing here may raise out of the enrichment stage; the SF invariant that
enrichment degrades to the unenriched fallback on any failure is unchanged.

## Measurement

`scripts/source_funnel.py` carries a NOTE — "production runs these gates only on
FETCHED pages (enrich.py:456); stored raw_html never reaches them" — which C3
makes false. It is rewritten, and a story-level counterfactual is added: of the
601 zero-citation stories, how many gain at least one attributed candidate from
feed mining alone.

That number is exactly computable offline: the gates are deterministic,
unchanged by this work, and run against stored bytes.

**Measured after implementation.** `citation_channel()` in
`scripts/source_funnel.py`, against the 2026-08-31 corpus:

```
enriched stories 848, of which 247 harvested a citation
and 601 harvested none (29.1% harvest rate)

of the 601 zero-citation stories:
   18  could not be matched back to their items
   15  gain an attributed candidate from feed mining   2.6% of 583 matched
    7  of those are domain-corroborated
```

Smaller than the funnel's 150 surviving items implies, and the gap is
explained rather than explained away: only 848 of 7,655 clusters were ever
enriched, so most attributed items belong to clusters that never became
stories. 150 x (848/7,655) is about 17, and 15 is what that predicts.

The concentration is the confirmation that matters. The top outlet behind the
gains is `securityboulevard.com` (9 of the contributing items), which is one of
the two outlets SF R8 named as refusing automated requests. C3 is a narrow
backstop hitting close to where the spec said the hole was, not a broad win —
and it should be reported that way. The broad win, if it comes, is C1/C2.

**The C1/C2 effect is not measurable offline.** It depends on what live fetches
return. It will be reported as a bounded structural claim — every enriched story
now reads at least one of its own links before the budget is spent, where
previously a full search page consumed it — and not as a rate. Any rate quoted
for it would be invented.

## Out of scope

- Bounding total fetch *attempts*. Pre-existing and unchanged in kind, but note
  C2 grows the attemptable *set*: a previously-published URL was filtered out of
  `pool.urls` entirely and is now reachable. Attempts stay bounded only by the
  candidate list's length.
- `sourcing.rewrite_url`'s output is not re-checked against the pool, so an
  arXiv `/abs/` rewrite can yield a URL that never passed `admissible`.
  Pre-existing and narrow (arXiv-only, deterministic), but C2 slightly widens
  the `page_links` it draws from. Recorded so it is a known hole rather than a
  discovered one.
- `test_inv_published_source_is_attributed_by_the_chosen_coverage` stays red,
  and C1 will likely make the gap it documents **wider**: a non-coverage page
  is now fetched on nearly every story, so more citations are harvested from
  pages that are not the chosen coverage. The 41% mismatch it records should be
  expected to grow at the next measurement. That is the invariant doing its
  job, not this change regressing.
- `count=5`, and every other paid-API cost knob.
- The two out-of-scope drift invariants named under Testing.
- `source_rate_floor_noncve`, left at 0.35 pending a live run.
