# Source provenance: what the `Source:` link claims, and what it ranks by

Date: 2026-08-31
Status: design approved. Supersedes one invariant of the 2026-08-03 source-first
spec; the rest of that spec stands.

## Problem

`material.attributions` is a flat list. `sourcing.source_candidates` is called
once per fetched page (enrich.py:584) and once per feed row
(`_feed_attributions`), and every candidate lands in the same pool with no
record of which page's markup produced it. `SourceCandidate` has no origin
field.

The 2026-08-03 spec is written throughout in the frame of ONE article and its
own citations — "the article names its own source" (R4), R2's off-host filter
defined against "the article's own" domain. The implementation cannot express
that frame, let alone enforce it: by the time `_build_enrichment` picks a
source, the page that cited it is unrecoverable.

`prompts/enrich.md` states the frame as fact to the model — "ATTRIBUTED SOURCE
LINKS (extracted from the coverage's own citations)". That has never been true.
The block is pooled across every page fetched for the story, most of which are
search results about the story rather than the coverage.

Measured 2026-08-31 by fetching the coverage page for the 30 most recent
stories carrying both links: **9 of 22 reachable pairs (41%) had no citation
relationship at all.**

## What the measurement actually showed

Two further measurements against `state/cybersauce.db` (440 published stories
carrying both a coverage and an original link, with sightings recorded) changed
the shape of the problem.

**Where published sources come from:**

```
published ORIGINAL provenance channel        published COVERAGE channel
  harvested citation    99  (22%)              search result   190  (43%)
  search result only    89  (20%)              citation          1  ( 0%)
  neither (pool)       252  (57%)              neither (pool)  249  (57%)
```

**Where published coverage comes from**, against the cluster's own row links
(449 of the 482 both-link stories matched back to their cluster):

```
  coverage IS a row link                 73  (16%)
  coverage same-site as a row link      180  (40%)
  coverage unrelated to any row link    196  (44%)
```

Only 22% of published sources ever passed through the citation channel. The
other 78% were picked by the model out of the candidate pool and were never
attributed by anything.

The two numbers are not in conflict, and the gap between them is the whole
finding. 41% of pairs have no citation relationship *in the world*. 78% have
none *in our data*. The difference — roughly a third of all pairs — is coverage
that genuinely does cite its source, on a page we never read. Today
`_build_enrichment` cannot distinguish "the coverage does not cite this" from
"we never opened the coverage".

Current filtered source rates are 68.0% non-CVE (floor 0.35) and 29.6% CVE
(floor 0.15). A rule requiring the source to be a harvested candidate of the
chosen coverage nulls ~78% of published sources and breaches both floors
immediately.

## Decision: the `Source:` link is a pointer, not a claim

`Source:` means **the primary document this story is about**. It does not
assert that the chosen coverage cites it. The reader's use is convenience —
reaching the primary document directly instead of reading the coverage and
following its link — and that value does not depend on our having verified the
citation edge.

This is a product decision, taken 2026-08-31 with the measurements above in
hand. It settles three things:

- **Provenance never vetoes.** No source is dropped for failing to be
  attributed by the chosen coverage.
- **Provenance ranks.** Where a choice exists, a candidate the chosen coverage
  cites is preferred over one it does not.
- **A confirmation fetch is not justified.** Fetching the coverage to check the
  citation edge was considered and rejected: with no veto it would spend a
  network round-trip to label a link that publishes either way. Provenance for
  the chosen coverage is instead harvested from the fetch `_gate_recency`
  already performs on chosen URLs (enrich.py:458), at no additional request.

### Retired invariant

`test_inv_published_source_is_attributed_by_the_chosen_coverage` asserts the
2026-08-03 frame. That frame is now overruled for the published field, so the
test is **retired with the measurement as its evidence**, not made to pass —
the same disposition as the NOTE C3 falsified in a3326e4. It is replaced by a
control asserting the ranking rule that does hold (R6 tier 1, below).

R6's invariant is untouched. Its test has the model returning
`original_source_url: null`, so it exercises only the deterministic fallback.
Declining to guess between two candidates is not a veto of anything the model
chose, and that test flips to passing under this design.

### Not the staged redesign

The 2026-08-31 staged redesign — pick coverage, fetch it, extract the source
from it, write the block from coverage+source, replacing today's single LLM
call — is not required and is not undertaken here. It exists to make the
citation edge *derivable*. This design does not need the edge to be derivable,
only recorded where it is already known. The single enrichment call stands.

## Design

### P1 — record the origin

`SourceCandidate` gains `origin: str`, the URL of the page whose markup yielded
the candidate. `source_candidates(article_url, links)` already receives it;
`_feed_attributions` sets the row's own `link`, which is the article the RSS
entry represents.

This is the field whose absence made the frame inexpressible. Everything below
is a consumer of it.

### P2 — R6, re-derived for the narrowed field

R6 as written: "Where exactly one entity-corroborated candidate survives, fall
back to it deterministically rather than emitting null." The implementation
takes the first `domain_match` in sort order regardless of how many survived,
so an ambiguous field is resolved by ordering.

Implementing "exactly one" against the pooled field would have been a recall
loss, and a worsening one: the 2026-08-31 syndication/R5 work and the
input-coverage work both raised candidate recall, which makes "exactly one"
true *less* often across the pool. Scoping the count to a single article's
citations reverses that — one article typically cites zero, one, or two
off-host attributed documents — which is why P1 has to land before R6 can be
honored without cost.

Two tiers, both requiring exactly one `domain_match` candidate:

- **Tier 1** — candidates whose `origin` is the chosen coverage. Exactly one
  → take it.
- **Tier 2** — reached only when tier 1 is **empty**, never when it is
  ambiguous: the whole pooled field, same exactly-one rule.

Ambiguity in tier 1 stops there. Two corroborated candidates cited by the
coverage itself is precisely the case R6 says to leave to the model. Falling
through to a wider field could only produce a *less* grounded pick from a
*more* ambiguous set.

Tier 2 keeps the 78% pooled population reachable. Under "pointer, not claim" a
lone corroborated candidate from any page read for this story is a defensible
pick rather than a guess.

**Counting is over `domain_match`, not `corroborated`.** R6 says
"entity-corroborated", but R4's post-implementation measurement narrowed the
trusted set: "A domain match is the only one trusted without review and is what
the deterministic fallback may pick; a path-only match ... never becomes a
source on its own." Counting path-only candidates as competition would let a
known false-positive class — R4 measured `TanStack` matching a rival's URL slug
— suppress a genuine find. The path arm still ranks and still reaches the
model; it neither wins nor blocks the deterministic pick.

### P3 — carry the origin into the published enrichment

`Enrichment` gains `source_attributed_by: str | None` — the origin of the
chosen source where it is known, `None` otherwise (which, on today's mix, is
most of the time). It is the fact `_best_row` needs and the record of which
page, if any, backs the published pair.

### P4 — intra-run best-of

The 2026-08-03 spec's "Intra-run best-of" is unimplemented: `_best_row` returns
the first row carrying a link, where the spec says "Prefer the row whose
article yielded an attributed source, tie-break by earliest."

It has no test because `_best_row(cluster)` cannot express the rule — nothing
in its arguments knows which article yielded a source. That signature is the
evidence, and P3 is the fix. The signature becomes
`_best_row(cluster, enrichment=None)`:

1. the row whose `link` equals `enrichment.source_attributed_by`, if any;
2. otherwise the first row carrying a link;
3. otherwise `cluster.rows[0]`.

Tie-break by earliest is free: rows arrive earliest-first, so a stable scan
gives it. `one_liner` passes `None` and keeps today's behavior.

### P5 — document identity across equivalent URL forms

Story `llm-agent-context-exfiltration` published Coverage
`arxiv.org/html/2608.27800v1` and Source `doi.org/10.48550/arxiv.2608.27800` —
the same paper twice. `_build_enrichment`'s same-site guard waved it through
because the registrable domains genuinely differ.

`sourcing.document_id(url) -> str` returns a canonical identity for URL forms
known to denote one document, `""` when there is no rule. arXiv is the first
and currently only entry: `abs`, `html`, `pdf`, and any `vN` suffix, plus
`doi.org/10.48550/arXiv.{id}`, all collapse to `arxiv:{id}`.

The guard in `_build_enrichment` becomes: reject the source when it shares a
site with the coverage **or** when both carry the same non-empty
`document_id`. Empty ids never match each other, so an unknown form is
unaffected.

This is not a provenance veto and does not contradict "provenance never
vetoes". It is the existing same-site duplicate guard, widened to catch a
duplicate it was blind to. The question it answers is "are these two links the
same document", never "did the coverage cite this one".

This is deliberately an identity table, not a rewrite: R7's `rewrite_url`
changes what we publish, and `document_id` only answers whether two URLs are
the same thing. Keeping them separate means adding a new equivalence cannot
change any published URL.

### P6 — tell the model what the block actually is

Each line of the attribution block carries the page that cited it. The header
stops asserting the citations came from the coverage — they did not — and says
what they are: links attributed as sources by pages read for this story, each
labelled with the page that cited it. The model is instructed to prefer a
candidate cited by the coverage it chose.

This is the only channel through which the 78% pooled population can improve
without a veto: the model can act on the citation edge when it exists, because
for the first time the edge is visible to it.

## Out of scope

- **The staged redesign.** See above; not required by this design.
- Any change to how pages are fetched. SF R8 outlets stay unread and their
  stories keep publishing with whatever the feed channel yields.
- Changing the `story_links` role vocabulary. `Source:` keeps one meaning; no
  third "unconfirmed" link state is introduced.
- Re-tuning `source_rate_floor_noncve` (0.35) or `source_rate_floor_cve`
  (0.15). The floors are re-measured, not moved. See the recall note below for
  what to watch on the first live run.

## Recall: the deterministic channel loses, and the offset is unmeasurable offline

"Nothing here vetoes" is true and does not mean the rates hold. "Exactly one"
is strictly more restrictive than "the first `domain_match` in sort order", so
the deterministic channel's yield can only fall. Tier 2 recovers the pooled
*reachability* the retired invariant would have destroyed; it does not recover
picks the old rule made from an ambiguous field.

Measured 2026-08-31 over stored feed `raw_html` — the one citation channel an
offline corpus can replay — for the 48 clusters yielding at least one
domain-matched candidate:

```
  a single article cites 2+ domain-matched candidates   11   22.9%   (now declined)
  exactly one candidate overall, old and new agree      37   77.1%
```

So roughly **a fifth of deterministic picks are given up**, in exchange for not
resolving an ambiguous field by sort order. Two things push the other way and
neither can be priced offline: tier 1 fires where the pooled field is ambiguous
but the coverage's own citations are not, and P6 puts the citation edge in
front of the model for the first time. The net is unknown.

Watch the filtered non-CVE rate (68.0% at merge, floor 0.35) and filtered CVE
rate (29.6%, floor 0.15) on the first live runs. Both carry roughly 2x
headroom, so a 23% loss on one channel does not threaten either floor on its
own — but the prediction here is a direction, not a number, and it should be
checked rather than assumed.

## Testing

- `SourceCandidate.origin` is the article URL for a fetched page and the row's
  own link for a feed candidate.
- R6 tier 1: exactly one domain-matched candidate cited by the chosen coverage
  is taken deterministically.
- R6 tier 1 ambiguity: two domain-matched candidates cited by the coverage
  yield no deterministic pick, and do NOT fall through to tier 2. (This is
  `test_inv_sf_r6_deterministic_fallback_requires_exactly_one_candidate`,
  which XPASSes and loses its strict marker.)
- R6 tier 2: no candidate from the coverage, exactly one domain-matched
  candidate elsewhere in the pool is taken.
- R6 tier 2 ambiguity: two elsewhere yields none.
- A path-only match neither wins the pick nor suppresses a domain match that
  competes with it (R4 control, extended).
- No veto: a source the model chose that the chosen coverage does not cite is
  still published, and `source_attributed_by` is `None`.
- `_best_row` returns the row whose link attributed the source when one did,
  the first linked row otherwise, and `cluster.rows[0]` when no row has a link.
- `one_liner` is unchanged with no enrichment in hand.
- `document_id` collapses arXiv abs/html/pdf/vN and the 10.48550 DOI to one id,
  and returns `""` for everything else.
- The `llm-agent-context-exfiltration` pair — coverage `arxiv.org/html/...v1`,
  source `doi.org/10.48550/arxiv....` — is rejected as the same document.
- The attribution block rendered into the prompt carries each candidate's
  origin page.
- Enrichment still degrades to the unenriched fallback on any failure —
  nothing here may raise out of the stage.
