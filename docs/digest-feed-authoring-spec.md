# Digest Feed Authoring Spec

The contract for publishing to the digest feed (`/digests`). Written for
the CyberSauce pipeline (repos\cybersauce, cron-driven via Hermes), but a human
following the same rules can also publish by hand.

## The contract in one paragraph

Write one MDX file per digest to `content/digests/<YYYY-MM-DD-HHmm>.mdx`
(UTC timestamp of the run), commit it to **`main`**, push. Cloudflare Pages
auto-builds `main` and deploys to production. The build **fails loudly** on any
malformed frontmatter, so a bad file blocks deployment rather than publishing
broken content.

This is the **content lane** of the two-lane branching model: commits touching
only `content/digests/**` go straight to `main` without staging or review.
The lane is scoped to this directory because `mdx.validate()` (which runs before
git, and is what makes skipping review safe) only sees generated digests —
hand-written blog posts are code-lane and go via `staging`. See
`docs/DEPLOY.md` → "Branching model — two lanes".

## File location and naming

- Directory: `content/digests/` — automated commits must touch **only** this
  directory (never `git add -A`). Human work never touches it. Those disjoint
  paths are what keep automated pushes to `main` conflict-free and make
  promotion merges impossible to conflict; see docs/DEPLOY.md.
- Filename: `<YYYY-MM-DD-HHmm>.mdx` in UTC, e.g. `2026-07-13-1400.mdx`.
  The filename becomes the permanent URL (`/digests/2026-07-13-1400`) and
  its lexicographic order is the feed order — never rename a published file.
- Files starting with `_` (e.g. `_template.mdx`) are ignored by the build.

## Frontmatter schema

```yaml
---
title: "Headline Of The Single Most Impactful Story Goes Here"  # required, ≤70 chars — see "Choosing the top story" below
excerpt: "Card teaser shown when top_stories is omitted." # required, ≤160 chars
date: "2026-07-13T14:00:00Z"                            # required, FULL ISO 8601 datetime
top_category: "Vulnerabilities & CVEs"                  # required, exact key from registry — the top story's section
description: "Optional SEO meta description."           # optional, defaults to excerpt
top_stories:                                            # optional, bulleted headlines on card/permalink
  - title: "Headline of the first story"                # list the top story first
    url: "https://source.example.com/article"           # optional per entry — omit to render unlinked
    summary: "One plain-text sentence of context."       # required per entry — no markdown, no links
  - title: "Headline with no known source link"
    summary: "One plain-text sentence of context."
draft: false                                            # optional, defaults to false
---
```

### Choosing the top story

Every digest covers all five report sections internally, but `title` and
`top_category` foreground exactly one story: the single most impactful item
in this run, regardless of which section it falls under. Weigh, in order:

1. **Reach** — how many people or organizations are affected.
2. **Severity at a widely-used target** — a serious flaw in a widely-deployed
   product or vendor outweighs a narrower or less-consequential one, even if
   the latter has a higher CVSS score.
3. **Recency** — it must be genuinely new in this run. A recap of a previous
   digest's lead story doesn't qualify on its own, even if still unpatched.

`top_category` names that story's section. `title` is that story's headline
verbatim — no leading date/time (the card and permalink already render the
timestamp from `date`) and never a generic `CyberSauce Intel — <timestamp>`
label.

If `top_stories` is present, list the top story first.

Validation rules (enforced at build time by `src/lib/digests.ts`):

| Field | Rule |
|---|---|
| `title` | non-empty string, the top story's headline verbatim (see "Choosing the top story" above) — no date/time prefix, not a generic timestamp label |
| `excerpt` | non-empty string; shown as a plain paragraph on index cards **only when `top_stories` is omitted** — otherwise it's used just as the meta description fallback |
| `date` | full ISO 8601 **datetime** (`2026-07-13T14:00:00Z`). A bare date (`2026-07-13`) fails the build — posts are sub-daily and must sort within a day. Rendered client-side in the visitor's local timezone (via `Intl.DateTimeFormat`), falling back to the UTC string if that fails or before JS hydrates |
| `top_category` | must exactly match a key in `src/content/digests-categories.ts` — the section of the top story as determined above. Displayed as an icon only (no text label) on the card and permalink header — the category name is still present for accessibility (screen readers, hover tooltip) but not shown visually. Current keys: `Active Exploits & Incidents`, `Vulnerabilities & CVEs`, `Threat Research & Deep Dives`, `Vendor Bulletins & Advisories`, `Lesser-Known / Under-Reported` |
| `description` | if present, non-empty string |
| `top_stories` | optional array of `{ title, url?, summary }`. `summary` is one plain-text sentence of context (no markdown, no links) and is required per entry when `top_stories` is used. When present, rendered as a bulleted list on the card (and takes over from the `excerpt` paragraph) — each item shows the headline (linked when `url` is set, otherwise plain bulleted text) followed by its `summary` sentence. **Do not fabricate `url` values** — omit the field for any story without a confirmed source link |
| `draft` | `true` excludes the post from the build entirely; omit or `false` to publish |

To add a new category: one line in `src/content/digests-categories.ts`
(display name → lucide icon). Do this in a normal reviewed change, not an
automated commit.

## Body rules

- Standard Markdown only: headings, paragraphs, lists, blockquotes, fenced code
  blocks, tables, links.
- Start headings at `##` — the page renders the h1 from `title`.
- **No JSX, no raw HTML, no imports, no iframes/embeds** — the site's CSP
  blocks third-party embeds, and the MDX pipeline is not configured for
  components in content.
- Links to sources are encouraged; external links open in a new tab
  automatically.

## Publishing flow

```
CyberSauce run → write content/digests/<ts>.mdx → git commit → git push origin main
      → Cloudflare Pages builds main → live at example.com/digests
```

- Commit message convention: `content(digests): <ts> digest` (keeps
  automated commits greppable and obviously safe to merge around).
- If the push is rejected (a human promoted staging→main moments earlier):
  `git pull --rebase origin main` and push again — content-only commits never
  conflict because nothing else touches `content/digests/`.
- A failed Cloudflare build (bad frontmatter) publishes nothing; fix or delete
  the offending file and push again. Note this is the *second* line of defence:
  CyberSauce validates the MDX before it ever reaches git, so a malformed
  digest should never get this far.

### Push cadence ⚠️

The cron runs hourly, but **MDX pushes are throttled to ~every 4 hours**. Each
push to `main` triggers a full Cloudflare production build, and the Free plan
allows 500/month — hourly pushes would be ~730/mo and would stop production
deploys mid-month. Do not raise the push cadence without re-reading
`docs/DEPLOY.md` → "Build budget".
