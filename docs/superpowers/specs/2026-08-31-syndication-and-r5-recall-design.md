# Syndication footers and R5 document-wide corroboration

Date: 2026-08-31
Status: implemented on `fix/sourcing-recall-r5-syndication`
Extends: `2026-08-03-source-first-enrichment-design.md` (SF)

## Problem

Two of the source-first spec's own rules were unreachable in the built system,
both inside `sourcing.source_candidates`, and both visible as strict-xfail
entries in `tests/test_spec_invariants.py`.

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
"originally published at", and "appeared first on". Kept separate from
`_ATTRIBUTION_RE` because the two make different claims. An attribution says
"this reporting is based on that document"; a footer says "this exact article
first appeared at that URL". `SourceCandidate.kind` records which fired.

Folding them into one regex was considered and rejected: the path requirement
below applies to syndication only, so the code would have to re-derive which
form matched in order to know whether to apply it.

### S2 — a syndication link must carry a path

`has_path()`. A footer linking a bare host is naming a *brand*, not a post.
This is what makes the rule safe:

| | count | character |
|---|---|---|
| items carrying a footer phrase | 912 | |
| footer link is same-site | 776 | already dropped by SF R2 |
| off-host, path ≥ 1 segment | **114** | real articles, all of them |
| off-host, bare host | 22 | homepages, all of them |

The 22 are 5 network siblings (fedscoop, statescoop and defensescoop all
footer as "appeared first on CyberScoop" and yield a naked `cyberscoop.com`),
16 Security Boulevard vendor homepages of identical shape, and one malformed
href. `same_site()` cannot catch the scoop cases because the registrable
domains genuinely differ; path depth catches all of them without needing a
table of which publications are related.

No misclassification in either direction on this corpus, so depth is the whole
rule. A network-sibling table was not built.

### S3 — syndication takes no ranking or trust privilege

Syndication candidates sort by the existing key and are auto-pickable only
where the entity/domain rule already says so (30 of 114). A footer is strong
evidence, but granting it `domain_match` would overload a flag that means
"the named organization owns this domain", and would change how often SF R6's
"exactly one candidate" holds — sequenced deliberately last, and not this
branch's to move.

### S4 — R5: gate 3 scans the whole page

`PageLink` carries `page_sentences`, every sentence of its page in document
order, as one tuple shared by reference across that page's links.
`_named_organizations` reads the link's own sentence first — so the nearest
mention still wins and every pre-R5 answer is preserved — then the rest of the
page.

Gates 1 and 2 are untouched, so this cannot widen the candidate set. It only
moves candidates rightward along the corroboration scale.

## Measured

`scripts/source_funnel.py`, 12,001 stored items, each variant produced by
disabling the other half:

| | attributed | corroborated | domain_match |
|---|---|---|---|
| before | 39 | 35 | 28 |
| R5 only | 39 | 36 | 31 |
| syndication only | 151 | 144 | 60 |
| after | **151** | **145** | **64** |

R5 cannot move `attributed` even in principle. All recall comes from
syndication; R5 converts candidates the pipeline already had.

Floors in `tests/test_source_baseline.py` ratcheted 39/35/28 → 151/145/64 in
the same commit, per that module's convention.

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
`content:encoded` and has no `<head>`. It exists only on fetched pages. See
follow-ups.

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

## Follow-ups, both owned elsewhere

**`rel=canonical` on fetched pages (SF R1/fetch path).** The structural rule
that retires `_SYNDICATION_RE`. Unavailable from stored feed HTML; belongs to
whoever owns the fetch path.

**LLM adjudication when the deterministic gates find nothing (SF R6).** Where
no candidate survives, hand the surviving off-host links to the model and let
it judge whether the sentence presents the link as the source. Sized against
the corpus: 1,122 items have off-host links but no candidate, at a median of 1
link and 262 characters each — cheap.

It belongs in the enrich prompt, not in `sourcing.py`, for two reasons. SF R6
already places the model exactly there ("Deterministic filtering narrows the
field; the model does the judgment"), so the existing per-story call can carry
it as a second, clearly weaker block at no additional call. And `sourcing.py`
is depended on as pure: `scripts/source_funnel.py` runs the real
`source_candidates` over all 12,001 items so the measurement cannot drift from
the shipped code, and `tests/test_spec_invariants.py` does the same. A network
call inside it would either make the funnel unrunnable or stop it measuring
production.

## Testing

Both drift entries in `tests/test_spec_invariants.py` XPASS and their
`xfail(strict=True)` markers are deleted, converting them to controls:

- `test_inv_sf_r5_entity_named_upstream_of_its_link_still_corroborates`
- `test_inv_syndication_footers_yield_the_original_post` (3 forms)

Unit coverage in `tests/test_sourcing.py` for `is_syndication`, `has_path`,
the kind label, the bare-host rejection, and R5's nearest-mention preference.
