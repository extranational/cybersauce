# Syndication footers and R5 document-wide corroboration

Date: 2026-08-31
Status: implemented on `fix/sourcing-recall-r5-syndication`
Extends: `2026-08-03-source-first-enrichment-design.md` (SF)

## Problem

Two of the source-first spec's own rules were unreachable in the built system,
both inside `sourcing.source_candidates`, and both recorded as strict-xfail
drift entries in `tests/test_spec_invariants.py`.

**SF R5 was never implemented.** The rule reads: "Entity recurrence signals
that a source exists; the link may sit in any sentence mentioning it, not the
first. In the SecurityWeek article Claroty is named in five sentences and only
the fifth carries the href. Scan every sentence mentioning the entity, not just
the first attribution." `source_candidates` read `link.sentence` for both the
attribution test and the entity test, so a source named upstream of its own
href never corroborated, and could never be the R6 deterministic pick.

**Syndication footers were invisible.** SF R3's attribution forms were derived
from five hand-picked articles. Aggregators do not write attributions; they
append a generated footer — "The post X appeared first on Y". 912 of the
12,001 corpus items carry one and `source_candidates` returned a source for
none of them. `securityboulevard.com` is the 4th-largest non-CVE feed at 222
items and is a pure syndication aggregator.

## Rules

### S1 — syndication is a candidate kind, not a fourth attribution form

`_SYNDICATION_RE` matches three generated forms: "read the original post at",
"originally published at", and "the post … appeared first on". Kept separate
from `_ATTRIBUTION_RE` because the two make different claims. An attribution
says "this reporting is based on that document"; a footer says "this exact
article first appeared at that URL". `SourceCandidate.kind` records which gate
admitted a candidate.

Folding them into one regex was rejected: the path requirement below applies to
syndication only, so the code would have to re-derive which form matched in
order to know whether to apply it.

Matching "appeared first on" *bare*, without the "the post" anchor, was tried
and rejected on measurement. It admits exactly one extra item, and its only
unique survivors are section index pages — `easydmarc.com/blog`,
`signmycode.com/resources` — not articles. The footers whose "The post …"
prefix gets clipped by sentence splitting are the ones naming a bare host,
which S2 rejects anyway. One index page does not pay for an unanchored match on
a phrase that can occur in ordinary prose.

### S2 — a syndication link must carry a path

`has_path()`. A footer linking a bare host is naming a *brand*, not a post.
With the shipped regex, over 12,001 stored items:

| | items | character |
|---|---|---|
| text carries a footer phrase | 912 | |
| footer links are all same-site | 722 | already dropped by SF R2 |
| yields an off-host link **with a path** | **114** | real articles |
| yields only an off-host **bare host** | 4 | homepages |

The bare-host population is larger than 4 under a looser phrase match — a
broad "appeared first on" probe surfaces 22, and every one is a homepage: 5
network siblings (fedscoop, statescoop and defensescoop all footer as "appeared
first on CyberScoop" and yield a naked `cyberscoop.com`), 16 Security Boulevard
vendor homepages of identical shape, and one malformed href. `same_site()`
cannot catch the scoop cases because the registrable domains genuinely differ.
`has_path` catches all 22 without a table of which publications are related,
which is what makes the narrower regex safe to ship.

No misclassification in either direction on this corpus, so depth is the whole
rule. A network-sibling table was not built.

### S3 — syndication takes no ranking or trust privilege

Syndication candidates sort by the existing key and are auto-pickable only
where the entity/domain rule already says so. A footer is strong evidence, but
granting it `domain_match` would overload a flag that means "the named
organization owns this domain", and would change how often SF R6's "exactly
one candidate" holds — sequenced deliberately last, and not this branch's to
move.

`kind` is therefore recorded but unread: `_build_prompt` does not emit it, so
nothing in the pipeline consumes it yet. Surfacing it to the model is a change
to the enrich prompt and is listed as a follow-up.

### S4 — R5: the domain arm scans the whole page

`PageLink` carries `page_sentences`, the page's sentences in document order, as
one tuple shared by reference across that page's links.

The two arms of corroboration are **not** treated alike:

- The link's **own sentence** gets both arms, domain and path. A name appearing
  in the URL's path is weak evidence, but it is evidence about *this* sentence.
- The **rest of the page** feeds the domain arm only.

Widening the path arm to the whole page was implemented, measured, and reverted.
It produced two false positives on the corpus and no true ones. The bare token
`Security`, lifted from a sentence about alert triage, path-matched
`darkreading.com/identity-access-management-security/…`, and `WordPress`
path-matched an unrelated `slcyber.io` research post. Both would have reached
the model labelled as the organization behind the link. A name has to own the
domain to be trusted at a distance.

`page_sentences` is bounded to `PAGE_CHARS`, the same window `fetch_readable`
keeps. Past it the text is neither screened nor shown to the model, so an
entity harvested there would be an attribution the model cannot check and the
screener never saw — on a fetched page that tail is nav, related-story rails
and comment threads.

Gates 1 and 2 are untouched, so this cannot widen the candidate set.

## Measured

`scripts/source_funnel.py` over 12,001 stored items, each variant produced by
disabling the other half:

| | attributed | corroborated | domain_match |
|---|---|---|---|
| before | 39 | 35 | 28 |
| R5 only | 39 | 35 | 31 |
| syndication only | 150 | 143 | 58 |
| after | **150** | **143** | **63** |

R5 cannot move `attributed` by construction, and moves `corroborated` not at
all: because the page-wide scan feeds only the domain arm, every candidate it
converts goes straight to `domain_match`. All recall comes from syndication.

**What this changes in production.** Replaying SF R6's deterministic pick (first
`domain_match` in sort order) across the corpus, before vs after: **35 gained,
0 lost, 4 swapped.** Every gain is a syndication original — easydmarc, packet33,
aembit, d3security, flashpoint. All four swaps land on a better primary
document:

```
symfony.com/                                -> drupal.org/sa-core-2026-004
statescoop.com/coordinated-cyberattack...   -> cisa.gov/...advisories/aa26-097a
stepsecurity.io/blog/mini-shai-hulud...     -> github.com/.../GHSA-c9j4-9m59-847w
blog.talosintelligence.com/sd-wan-ongoing/  -> blog.talosintelligence.com/uat-8616-sd-wan/
```

Floors in `tests/test_source_baseline.py` ratcheted 39/35/28 → 150/143/63 in
the same commit, per that module's convention.

**Caveat on the evidence domain.** Every figure here comes from
`scripts/source_funnel.py`, which runs the gates over stored feed `raw_html` —
`content:encoded`, an article body with no chrome. Production applies them only
to *fetched* pages, which carry nav, rails and comment threads; that gap is
itself a live drift entry (`test_inv_feed_raw_html_is_mined_for_attributed_sources`).
So the precision costs measured here are a lower bound for the path that
actually ships. Bounding `page_sentences` to `PAGE_CHARS` and restricting the
page-wide scan to the domain arm are both responses to that.

The published-story rates are unchanged and could not have changed: they read
the historical `stories` ledger, so `enrichment.source_rate_floor_noncve` stays
at 0.35 until live runs measure the new gates. Raising it on projected
improvement would assert a number nothing has observed — the precise failure
the telemetry baseline exists to prevent.

## Rejected alternatives

Phrase matching is a weak general mechanism, so three structural rules were
measured against the same corpus first.

**`rel=canonical` pointing off-host — 0 of 12,001 items.** The correct signal
and the one that should eventually replace S1. Stored feed HTML is
`content:encoded` and has no `<head>`. It exists only on fetched pages.

**Anchor text names its own domain — 668 items, 647 net new.** A brand-link
detector, not a source detector: the sample is dominated by coverage
(nytimes, cnbc, techcrunch, wired, krebsonsecurity, youtube, outsideonline)
because newsletter roundups anchor every link with its outlet's name. It would
grow the LLM's attributions block from ~40 entries to ~700 while lowering its
average quality.

**Trailing position — 572 items.** The footer link is the last off-host link
in only 32 of 115 real cases; Security Boulevard appends "Permalink" and other
trailing links. Overlap with the true syndication set is 5 of 115. As a
standalone rule it fires on Mastodon and Reddit post links, `claude.ai/robots.txt`
and `lnkd.in` shorteners.

What makes phrase matching defensible *here specifically*, unlike SF R3's
attribution forms: a syndication footer is not prose. It is a fixed template
string a republishing plugin emits verbatim, which is why three forms reach 912
items.

## Follow-ups, all owned elsewhere

**`rel=canonical` on fetched pages (SF R1/fetch path).** The structural rule
that retires `_SYNDICATION_RE`. Unavailable from stored feed HTML.

**LLM adjudication when the deterministic gates find nothing (SF R6).** Where
no candidate survives, hand the surviving off-host links to the model and let
it judge whether the sentence presents the link as the source. Sized against
the corpus: 1,122 items have off-host links but no candidate, at a median of 1
link and 262 characters each — cheap.

It belongs in the enrich prompt, not in `sourcing.py`. SF R6 already places the
model exactly there ("Deterministic filtering narrows the field; the model does
the judgment"), so the existing per-story call can carry it as a second, clearly
weaker block at no additional call. And `sourcing.py` is depended on as pure:
`scripts/source_funnel.py` runs the real `source_candidates` over all 12,001
items so the measurement cannot drift from the shipped code, and
`tests/test_spec_invariants.py` does the same. A network call inside it would
either make the funnel unrunnable or stop it measuring production.

**Surface `kind` to the enrich prompt.** `_build_prompt` emits url, anchor,
sentence and entity. A candidate admitted by a footer is making a different
claim from one admitted by an attribution, and the model is not told which.

**`has_path` gates syndication only.** An *attribution* candidate can still be
a bare host and be auto-picked by R6 — before this branch, `https://symfony.com/`
was the R6 pick for a Drupal advisory item. R5 displaced it by accident rather
than by rule. Whether the path requirement should apply to every candidate is
an `enrich.py`/R6 question.

**`link.sentence` is not bounded by `PAGE_CHARS`.** `page_sentences` now is,
but a link sitting past the truncation point still contributes its own sentence
to a candidate, unscreened and invisible to the model. Pre-existing, narrowed
rather than introduced by this branch.

## Testing

Both drift entries in `tests/test_spec_invariants.py` XPASS and their
`xfail(strict=True)` markers are deleted, converting them to controls:

- `test_inv_sf_r5_entity_named_upstream_of_its_link_still_corroborates`
- `test_inv_syndication_footers_yield_the_original_post` (3 forms)

Unit coverage in `tests/test_sourcing.py` for `is_syndication`, `has_path`
(including query, fragment, double-slash and schemeless input), the kind label,
the bare-host rejection, R5's nearest-mention preference, the page-wide scan's
refusal to corroborate on a path-only match, and gate 2 still excluding an
unattributed link however often its owner is named elsewhere.
