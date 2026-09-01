# Source-first enrichment and multi-outlet deduplication

Date: 2026-08-03
Status: design approved in outline; extraction rules derived from corpus examples

## Problem

The digest reprints the same five outlets and rarely reaches the report behind
the story. Three symptoms, one theme.

**The digest is a reformatted feed of sites the reader already follows.**
Coverage links in published digests concentrate hard:

```
coverage links: 273
  cybersecuritynews.com 76 · thehackernews.com 39 · cve.threatint.com 30
  bleepingcomputer.com 26 · securityweek.com 23      = 71% from five domains
```

At item level, 82% of everything reported comes from five sources, and
`CVE ThreatInt` alone is 68% of reported items at a **100% hit-rate** — every
item it emits is published. arXiv converts at 38%, r/netsec 61%, 404 Media 26%.
The pipeline relays volume rather than selecting.

**The source is missing 69% of the time.** Of 274 link lines, 273 carry
Coverage and 84 carry Original — and the populated ones are mostly more
coverage (`cve.threatint.com` 24, `cybersecuritynews.com` 9, `securityweek.com`
6) rather than primary documents.

**The same story republishes when a second outlet covers it.** 27 of 803
stories have `report_count > 1`, worst `wordpress-preauth-rce` at 10x over three
days. 30 URLs appear in more than one digest; 21 are `reported` items, 9 never
entered `items` at all.

The value the digest can add — and the only thing that makes it worth reading
over the outlets themselves — is the primary document: the vendor advisory or
research report with the IOCs, affected versions, and methodology. That is
exactly what is being dropped.

## Root cause

`fetch_readable` reduces each page with `BeautifulSoup(...).get_text()`
(enrich.py:39), which discards every `<a href>`. The citation-following loop at
enrich.py:93 then runs `extract_urls()` over the stripped text, recovering only
URLs typed out as literal prose. Demonstrated on a three-link sample page: zero
of three recovered.

The in-corpus fallback does not compensate — across 2,782 vetted items with
`raw_html`, `extract_urls(summary + raw_html)` yields a median of 0 URLs per
item (mean 0.7).

So the candidate list the model picks `original_source_url` from is the
cluster's own links plus five Brave news results. The primary source is usually
not in it. The model is not failing; the answer is absent from its input.

Contributing factors:

- `websearch.search` uses `freshness="pw"`, hiding advisories published before
  the coverage citing them.
- The fetch loop orders search results first, so `max_fetches_per_story` is
  consumed by news; citation links land unfetched at the end of `candidates`.
- `valid_url()` checks list membership only — never that `original_source_url`
  differs from `best_coverage_url`.

## Rejected approach: domain tiering

An earlier draft ranked candidate domains into `primary` / `tracker` /
`coverage` tiers. Rejected: a primary source can be any vendor's security page,
a researcher's Substack, a GitHub advisory, or a court PDF, so an allowlist has
poor recall by construction. The corpus makes the point — `web-assets.claroty.com`
(a PDF on an asset subdomain) and `jesta.ai` would not appear on any list, while
`cisa.gov` and `aws.amazon.com` are configured news feeds in `sources.yaml`
*and* legitimate primary sources, landing the same domain on both sides.

The signal must be relational — what is this article citing as the thing it
reports on — not reputational.

## Extraction rules, derived from corpus examples

Five examples supplied and verified by fetching each.

| Article | Entity named in text | Source URL |
|---|---|---|
| securityweek.com/1-in-5-data-center-assets… | Claroty | web-assets.claroty.com/…/team82-data-center-report.pdf |
| cybersecuritynews.com/midnight-blizzard-hijacks-hotel-wi-fi | Microsoft | microsoft.com/en-us/security/blog/2026/07/31/captivecrunch… |
| cybersecuritynews.com/north-korean-hackers-hiding-malware | OpenSource Malware | opensourcemalware.com/blog/nullreceiver-dprk-c2-technique |
| darkreading.com/…/chinese-actor-deepseek-ai-agent-attack | Jesta | jesta.ai/blog/darkreasoning |
| arxiv.org/abs/2608.00150 | n/a (deterministic rewrite) | arxiv.org/html/2608.00150v1 |

### R1 — preserve anchors

`fetch_readable` returns page text plus `(url, anchor_text, sentence)` triples,
resolved to absolute URLs. Fixes the root cause.

### R2 — off-host filter

Discard every link whose registrable domain equals the article's own. This
removes related-articles, navigation, footer, and self-promotional cross-links
in one deterministic step, with no authority judgment.

Necessary because attribution-shaped self-links are common. The Midnight
Blizzard article carries three attribution-shaped sentences with links; only one
is a source. The other two — "A recent report on compromised Wi-Fi gateway risks
similarly warned…" and "Midnight Blizzard has previously used Teams chat
credential theft tactics" — both point back to `cybersecuritynews.com`. The
NullReceiver article carries three related-article links, all self-host.

### R3 — attribution sentences

Keep off-host links whose containing sentence carries an attribution
construction. Observed forms:

- "according to new research from X"
- "X said in a report shared with …"
- "X's report outlines …"
- "Analysts at X identified …"
- "according to a report published today"

### R4 — entity/domain corroboration

The organization named in the attribution sentences is the lookup key, and its
name matches the source domain in all four fetchable examples: Claroty →
`claroty.com`, Microsoft → `microsoft.com`, OpenSource Malware →
`opensourcemalware.com`, Jesta → `jesta.ai`. Normalize the entity name (strip
spaces, lowercase) and match against the registrable domain and path.

This is the discriminator that replaces tiering: the article names its own
source, and the domain confirms it.

**Measured after implementation.** Run over the 911 corpus items carrying
`raw_html`, 176 of which contain anchors: 40 candidates survive all three
gates. Matching the entity anywhere in domain *or path* produced clear false
positives — `May` → `oracle.com/security-alerts/cspumay2026.html` (a month),
`Bomb` → `blog.calif.io/p/…-http2-bomb` (a common noun), and `TanStack` →
`openai.com/index/our-response-to-the-tanstack-…` (the right vendor, a rival's
URL). Restricting to a **registrable-domain** match leaves 23 candidates, all
genuine: Microsoft → `msrc.microsoft.com`, Oracle → `oracle.com`, TanStack →
`tanstack.com`, Snyk, StepSecurity, Symfony, Verizon, Talos, SonicWall.

So corroboration has two strengths. A domain match is the only one trusted
without review and is what the deterministic fallback may pick; a path-only
match still ranks and still reaches the model as material, but never becomes a
source on its own. Month names are excluded from entity extraction outright.

### R5 — entity recurrence, link on any mention

Entity recurrence signals that a source exists; the link may sit in any sentence
mentioning it, not the first. In the SecurityWeek article Claroty is named in
five sentences and only the fifth carries the href. Scan every sentence
mentioning the entity, not just the first attribution.

### R6 — hand attributions to the LLM as explicit material

Pass surviving `(sentence, anchor_text, url, entity_match)` tuples to the enrich
prompt as a distinct block, and have the model pick `original_source_url` from
them. Deterministic filtering narrows the field; the model does the judgment.
Reject a pick sharing a host with `best_coverage_url`. Where exactly one
entity-corroborated candidate survives, fall back to it deterministically rather
than emitting null.

**Superseded in part, 2026-08-31.** R6's "exactly one" rule is implemented, but
scoped by provenance rather than counted against the pooled candidate field —
see `2026-08-31-source-provenance-design.md`. The same spec settles what a
published `Source:` link claims: the primary document the story is about, not
the document the chosen coverage cites. The frame this section is written in
("the article names its own source") still governs *extraction*; measurement
showed it cannot gate publication without nulling most sources.

### R7 — per-source URL rewrites

Rules that are deterministic per source, independent of attribution. arXiv:
rewrite `arxiv.org/abs/{id}` to the "HTML (experimental)" link
`arxiv.org/html/{id}v{n}` from the "Access Paper:" section — never the PDF.
Structured as a small rewrite table so further per-source rules can be added.

### R8 — unfetchable outlets

Some outlets refuse automated requests: darkreading.com returned `403 Forbidden`.
`fetch_readable` returns `None` and the story silently gets no source. Not
solvable by extraction.

**The item still publishes**, with coverage only. Record the fetch failure in the
run summary so the miss is visible rather than silent; revisit only if the
counter shows it happening frequently.

The feed does not compensate: all 42 Dark Reading items in the corpus have
non-empty `raw_html`, and zero yield any off-host URL — the RSS is summary-only,
so the article page is the sole channel.

Two things make this tolerable. The backfill path (below) recovers the source
when a *different*, fetchable outlet covers the same research, so a blocked
outlet delays the source rather than losing it. And requesting feed or API
access from the publisher is the correct escalation. Spoofing a browser
User-Agent to evade the block is explicitly not the approach: it circumvents a
deliberate access control, and edge WAFs of this kind fingerprint TLS handshakes
and header ordering rather than the UA string alone, so it tends to fail anyway.

## Remaining design

### Source-first presentation

Lead the story block with the primary document when one exists; coverage becomes
the secondary "as reported by" link. Currently inverted — `📎 Coverage` is
always present and `📄 Original` is an afterthought.

### One ledger for dedup and backfill

```sql
CREATE TABLE story_links (
    fingerprint     TEXT NOT NULL,
    url             TEXT NOT NULL,   -- normalized per dedupe.item_key rules
    role            TEXT NOT NULL,   -- coverage|original
    first_published TEXT NOT NULL,
    PRIMARY KEY (fingerprint, url)
);
```

Written in `stories.record_published` beside `upsert_story`, pruned on the same
`stories_retention_days` window. Serves two purposes:

- **URL-level dedup.** Filter already-published URLs out of `candidates` before
  the LLM sees them. Since `valid_url()` requires membership in `candidates`, a
  filtered URL cannot be chosen and `story_block` falls back to the cluster's own
  link (render.py:134). Fixes both the 21 reported-item repeats and the 9 that
  never entered `items`.
- **Source backfill detection.** Determine whether a published story already has
  a source.

### Compact source backfill

When a later outlet is suppressed as re-coverage but contributes a source URL
absent from the story's `story_links`, the next digest carries one line under
the relevant section:

```
📄 Source for <headline> — <domain>
```

No re-summarizing, no repeated bullets. Flows through the existing render and
assembly path. The URL is recorded so it backfills at most once.

### Intra-run best-of

`_best_row` returns `cluster.rows[0]` — earliest, not best (render.py:114).
Prefer the row whose article yielded an attributed source, tie-break by earliest.

Publication timing is unchanged: first sighting publishes immediately. Waiting
was considered and rejected — median spread between first and last outlet on the
same story is 14.3 hours (p75 32.6, max 169.5), so merging even half the outlets
would delay every story by half a day.

## Out of scope

- Settle windows or any delay to publication.
- Editing already-posted Slack messages or MDX files.
- Replacing label-similarity story matching from 35d1594; URL identity layers
  beneath it.
- The `CVE ThreatInt` volume imbalance (68% of reported items, 100% hit-rate).
  A real problem and the biggest single driver of outlet monotony, but it is a
  triage/selection fix, not a sourcing one. Should be its own spec.
- The CVE roundup's lack of cross-run memory. Across the 43 digests carrying the
  code-built `🔓 CVEs & KEV` section: 114 distinct ids, zero repeated. Item-level
  `disposition` already gives one-shot behaviour.

## Testing

- `fetch_readable` recovers anchor hrefs, resolves relative URLs, and returns
  containing sentences.
- Off-host filter drops self-host links; verified against the Midnight Blizzard
  article, where two of three attribution-shaped links are self-host.
- Attribution matching on each observed construction in R3.
- Entity/domain corroboration on all four fetchable examples.
- Entity recurrence: link found in the fifth mention (SecurityWeek/Claroty), not
  the first.
- arXiv rewrite: `/abs/2608.00150` → `/html/2608.00150v1`, never the PDF.
- A pick sharing a host with `best_coverage_url` is rejected.
- A URL in `story_links` is excluded from `candidates`; the SecurityWeek wp2shell
  URL published at 06:27 is not linkable by the 10:31 cluster.
- Backfill emits one source line for a suppressed outlet carrying a new source,
  nothing when the story already has one, and never twice for the same URL.
- A 403 from an outlet degrades to coverage-only and records the failure.
- Enrichment still degrades to the unenriched fallback on any failure — nothing
  in this change may raise out of the stage.
