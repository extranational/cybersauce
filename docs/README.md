# Reading guide

The design history of CyberSauce, in the order it was written. Most features
start as a spec (what and why, with the measurements behind it) and are built
from a plan (the step-by-step, test-first route to it). A few earlier documents
from before that loop settled live in `archive/`.

## Start here

1. [Architecture redesign: ingest / screen / consume](archive/2026-07-13-architecture-redesign.md):
   the trust boundary the rest of the system is built around.
2. [Testing the prompt-injection defenses](superpowers/specs/2026-08-10-injection-defense-testing-design.md):
   how the screen's recall and false-positive rate are measured, not assumed.
3. [Source provenance](superpowers/specs/2026-08-31-source-provenance-design.md):
   what the digest's `Source:` link claims, and how candidates are ranked.

## Specs

| Date | Spec | In one line |
|---|---|---|
| 2026-07-09 | [Port to a standalone Python project](superpowers/specs/2026-07-09-cybersauce-port-design.md) | Moving the prototype into a uv-managed, cron-driven CLI. |
| 2026-07-17 | [Triage, enrichment, and the new digest format](superpowers/specs/2026-07-17-triage-enrichment-design.md) | One cheap scoring pass before any expensive enrichment; impact tiers. |
| 2026-08-03 | [Source-first enrichment and multi-outlet dedup](superpowers/specs/2026-08-03-source-first-enrichment-design.md) | Link the original reporting, not whichever outlet we saw first. |
| 2026-08-04 | [A CVSS floor for the CVEs & KEV section](superpowers/specs/2026-08-04-cve-cvss-floor-design.md) | Score before gating; hold unscored CVEs instead of dropping them. |
| 2026-08-05 | [Search-derived source discovery](superpowers/specs/2026-08-05-brave-source-discovery-design.md) | Propose domains that keep covering the stories we publish. |
| 2026-08-10 | [Testing the prompt-injection defenses](superpowers/specs/2026-08-10-injection-defense-testing-design.md) | Seeds, mutations, recall floors, and a replay false-positive gate. |
| 2026-08-15 | [MDX frontmatter/body split](superpowers/specs/2026-08-15-mdx-frontmatter-body-split-design.md) | The model writes only the frontmatter; the body is rendered deterministically. |
| 2026-08-24 | [Recency gate, seed links, re-coverage backstop](superpowers/specs/2026-08-24-enrich-recency-and-seed-link-design.md) | Stop month-old pages posing as today's source. |
| 2026-08-31 | [Enrichment input coverage](superpowers/specs/2026-08-31-enrichment-input-coverage-design.md) | Read the story's own article before searching the web. |
| 2026-08-31 | [Source provenance](superpowers/specs/2026-08-31-source-provenance-design.md) | What `Source:` means, and what it ranks by. |
| 2026-08-31 | [Source telemetry baseline](superpowers/specs/2026-08-31-source-telemetry-baseline-design.md) | Turn a one-off measurement into floors the test suite enforces. |
| 2026-08-31 | [Syndication footers and document-wide corroboration](superpowers/specs/2026-08-31-syndication-and-r5-recall-design.md) | Recover sources that republishing plugins name in their footers. |

## Plans

| Date | Plan |
|---|---|
| 2026-07-17 | [v0.3 triage and enrichment](superpowers/plans/2026-07-17-v03-triage-enrichment.md) |
| 2026-08-03 | [Source-first enrichment](superpowers/plans/2026-08-03-source-first-enrichment.md) |
| 2026-08-04 | [CVE CVSS floor](superpowers/plans/2026-08-04-cve-cvss-floor.md) |
| 2026-08-05 | [Search-derived source discovery](superpowers/plans/2026-08-05-search-source-discovery.md) |
| 2026-08-10 | [Injection defense testing](superpowers/plans/2026-08-10-injection-defense-testing.md) |
| 2026-08-15 | [MDX frontmatter/body split](superpowers/plans/2026-08-15-mdx-frontmatter-body-split.md) |
| 2026-08-24 | [Typed config and enrichment/report refactor](superpowers/plans/2026-08-24-typed-config-enrich-report-refactor.md) |
| 2026-08-31 | [Source provenance](superpowers/plans/2026-08-31-source-provenance.md) |
| 2026-10-12 | [TinyFish search provider and fetch fallback](superpowers/plans/2026-10-12-tinyfish-search-and-fetch-fallback.md) |

## Archive and reference

- [Port implementation plan](archive/2026-07-09-port-implementation.md): the first plan, before the spec/plan loop.
- [Architecture redesign](archive/2026-07-13-architecture-redesign.md): ingest / screen / consume workers.
- [Content-borne attack screening](archive/content-borne-attack-screening-2026-07-13.md): the threat model behind the screen.
- [Content segregation implementation guide](archive/content-segregation-implementation-guide.md): how untrusted text is fenced in prompts.
- [Data flow: `run` → Slack](data-flow.md): one run, step by step.
- [Digest feed authoring spec](digest-feed-authoring-spec.md): the MDX contract the publisher writes to.
