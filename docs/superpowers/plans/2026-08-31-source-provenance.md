# Source Provenance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Record which page cited each source candidate, use that provenance to rank rather than veto, and make SF R6's "exactly one" rule implementable by scoping it to the chosen coverage's own citations.

**Architecture:** `SourceCandidate` gains an `origin` field set by the one function that already knows it (`source_candidates(article_url, links)`). Three consumers follow: a two-tier deterministic fallback that counts candidates within the coverage's own citations first, an `Enrichment.source_attributed_by` field that lets `render._best_row` express the spec's intra-run best-of rule, and a prompt block that shows the model the citation edge. A separate document-identity table fixes an arXiv/DOI duplicate the same-site guard was blind to.

**Tech Stack:** Python 3.10+, httpx, BeautifulSoup, pytest. No new dependencies.

## Global Constraints

- Spec: `docs/superpowers/specs/2026-08-31-source-provenance-design.md`. Every task below implements a numbered section (P1–P6) of it.
- **Provenance never vetoes.** No source may be dropped for failing to be attributed by the chosen coverage. Any task that removes a source for that reason is wrong.
- Nothing in enrichment may raise out of the stage — `enrich_cluster` catches and falls back. Do not add a raise path.
- The deterministic pick may only ever be a `domain_match` candidate (SF R4: "a path-only match ... never becomes a source on its own").
- Rows arrive earliest-first. A stable first-match scan is how "tie-break by earliest" is implemented; never sort rows.
- Run tests with `.venv/Scripts/python.exe -m pytest`. The suite is 918 tests and must stay green.
- Comments in this codebase carry reasoning and measurements, not restatements of the code. Match that density.

---

### Task 1: P1 — record each candidate's origin page

**Files:**
- Modify: `src/cybersauce/pipeline/sourcing.py` (`SourceCandidate`, `source_candidates`)
- Test: `tests/test_sourcing.py`, `tests/test_spec_invariants.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `sourcing.SourceCandidate.origin: str` — the URL of the page whose markup yielded the candidate, `""` when unknown. Every later task reads this field.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_sourcing.py`:

```python
def test_source_candidate_records_its_origin_page():
    """[SP P1] The candidate remembers which page's markup produced it."""
    article = "https://outlet.test/story"
    link = sourcing.PageLink(
        url="https://claroty.test/team82.pdf", anchor="the full report",
        sentence="According to Claroty's report the exposure is widespread.")
    got = sourcing.source_candidates(article, [link])
    assert len(got) == 1
    assert got[0].origin == article


def test_source_candidate_origin_is_per_call_not_per_link():
    """Two pages citing the same document yield two origins, not one."""
    link = sourcing.PageLink(
        url="https://claroty.test/team82.pdf", anchor="report",
        sentence="According to Claroty's report the exposure is widespread.")
    a = sourcing.source_candidates("https://one.test/x", [link])[0]
    b = sourcing.source_candidates("https://two.test/y", [link])[0]
    assert (a.origin, b.origin) == ("https://one.test/x", "https://two.test/y")
```

Append to `tests/test_spec_invariants.py`:

```python
def test_inv_feed_attribution_origin_is_the_rows_own_link():
    """[SP P1] A feed candidate's origin is the article the RSS entry is,
    not the feed. _feed_attributions passes the row link as the base."""
    cluster = _cluster(raw_html=CLAROTY)
    got = enrich._feed_attributions(cluster)
    assert [c.origin for c in got] == ["https://corp.test/story"]
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
.venv/Scripts/python.exe -m pytest tests/test_sourcing.py -k origin tests/test_spec_invariants.py -k origin -v
```

Expected: FAIL with `AttributeError: 'SourceCandidate' object has no attribute 'origin'`.

- [ ] **Step 3: Add the field**

In `src/cybersauce/pipeline/sourcing.py`, extend the dataclass:

```python
@dataclass
class SourceCandidate:
    url: str
    anchor: str
    sentence: str
    entity: str
    corroborated: bool
    domain_match: bool = False
    kind: str = "attribution"   # or "syndication"
    # The page whose markup yielded this candidate. The 2026-08-03 spec is
    # written in the frame of ONE article and its own citations ("the article
    # names its own source"); without this field that frame is inexpressible
    # downstream, because enrichment pools candidates from every page it reads.
    # Defaults empty so a hand-built candidate is simply unattributed.
    origin: str = ""
```

- [ ] **Step 4: Populate it**

In `source_candidates`, the construction at the end of the loop becomes:

```python
        out.append(SourceCandidate(url=link.url, anchor=link.anchor,
                                   sentence=link.sentence, entity=entity,
                                   corroborated=corroborated,
                                   domain_match=domain_match,
                                   kind="syndication" if syndicated else "attribution",
                                   origin=article_url))
```

`_feed_attributions` needs no change: it already calls
`sourcing.source_candidates(base, links)` with `base` set to the row's own
link, so the origin arrives correctly.

- [ ] **Step 5: Run the tests to verify they pass**

```bash
.venv/Scripts/python.exe -m pytest tests/test_sourcing.py tests/test_spec_invariants.py -v
```

Expected: PASS. The two `xfail(strict=True)` tests must still XFAIL — nothing in this task changes behavior.

- [ ] **Step 6: Commit**

```bash
git add src/cybersauce/pipeline/sourcing.py tests/test_sourcing.py tests/test_spec_invariants.py
git commit -m "feat(sourcing): record which page cited each source candidate"
```

---

### Task 2: P5 — document identity across equivalent URL forms

**Files:**
- Modify: `src/cybersauce/pipeline/sourcing.py` (new `document_id`, `same_document`)
- Modify: `src/cybersauce/pipeline/enrich.py` (new `_duplicates_coverage`, guard in `_build_enrichment`)
- Test: `tests/test_sourcing.py`, `tests/test_spec_invariants.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `sourcing.document_id(url: str) -> str` — `"arxiv:2608.27800"` for known arXiv forms, `""` when no rule applies.
  - `sourcing.same_document(a: str, b: str) -> bool` — True only when both ids are non-empty and equal.
  - `enrich._duplicates_coverage(url: str, coverage: str | None) -> bool` — the single duplicate test used by both the model-pick guard and the deterministic fallback in Task 3.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_sourcing.py`:

```python
def test_document_id_collapses_arxiv_url_forms():
    """[SP P5] abs/html/pdf and any version suffix are one paper."""
    for url in ("https://arxiv.org/abs/2608.27800",
                "https://arxiv.org/html/2608.27800v1",
                "https://arxiv.org/html/2608.27800v3",
                "https://arxiv.org/pdf/2608.27800",
                "https://www.arxiv.org/abs/2608.27800"):
        assert sourcing.document_id(url) == "arxiv:2608.27800", url


def test_document_id_collapses_the_arxiv_doi():
    """The 10.48550 prefix is arXiv's own DOI namespace; case varies in the wild."""
    assert sourcing.document_id(
        "https://doi.org/10.48550/arxiv.2608.27800") == "arxiv:2608.27800"
    assert sourcing.document_id(
        "https://doi.org/10.48550/arXiv.2608.27800") == "arxiv:2608.27800"


def test_document_id_is_empty_when_no_rule_applies():
    assert sourcing.document_id("https://claroty.test/team82.pdf") == ""
    assert sourcing.document_id("https://doi.org/10.1000/other.123") == ""
    assert sourcing.document_id("not a url") == ""


def test_same_document_never_matches_two_unknown_urls():
    """Empty ids must not collapse everything into one document."""
    assert sourcing.same_document("https://a.test/x", "https://b.test/y") is False
    assert sourcing.same_document("https://arxiv.org/abs/2608.27800",
                                  "https://doi.org/10.48550/arXiv.2608.27800") is True
```

Append to `tests/test_spec_invariants.py`:

```python
def test_inv_the_same_paper_is_not_published_as_both_coverage_and_source(
        tmp_path, monkeypatch):
    """[SP P5] Story llm-agent-context-exfiltration shipped Coverage
    arxiv.org/html/2608.27800v1 and Source doi.org/10.48550/arxiv.2608.27800 --
    the same paper twice. same_site() waved it through because the registrable
    domains genuinely differ."""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    cluster = _cluster(summary="paper at https://arxiv.org/html/2608.27800v1 "
                               "doi https://doi.org/10.48550/arxiv.2608.27800")
    client = _pages({})
    monkeypatch.setattr(enrich, "synthesize", lambda *a, **k: _llm(
        best_coverage_url="https://arxiv.org/html/2608.27800v1",
        original_source_url="https://doi.org/10.48550/arxiv.2608.27800"))
    result = enrich.enrich_cluster(cluster, _enrich_config(tmp_path), client)
    assert result.best_coverage_url == "https://arxiv.org/html/2608.27800v1"
    assert result.original_source_url is None, (
        "coverage and source are the same paper under two URL forms")
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
.venv/Scripts/python.exe -m pytest tests/test_sourcing.py -k document tests/test_spec_invariants.py -k same_paper -v
```

Expected: FAIL with `AttributeError: module 'cybersauce.pipeline.sourcing' has no attribute 'document_id'`.

- [ ] **Step 3: Add the identity table to sourcing.py**

Place next to `rewrite_url`, after the `_ARXIV_ABS_RE` definition:

```python
# Known-equivalent URL forms, as an IDENTITY table rather than a rewrite.
# rewrite_url changes what we publish; this only answers whether two URLs are
# the same thing, so adding an equivalence here can never change a published
# URL. arXiv is the first entry because it shipped the bug: story
# llm-agent-context-exfiltration published arxiv.org/html/2608.27800v1 as
# Coverage and doi.org/10.48550/arxiv.2608.27800 as Source -- one paper, two
# registrable domains, so same_site() had nothing to compare.
_ARXIV_PATH_RE = re.compile(r"^/(?:abs|html|pdf)/(\d{4}\.\d{4,5})")
_ARXIV_DOI_RE = re.compile(r"^/10\.48550/arxiv\.(\d{4}\.\d{4,5})", re.IGNORECASE)


def document_id(url: str) -> str:
    """Canonical identity for URL forms known to denote ONE document.

    Returns '' when no rule applies, which is the common case; callers must
    treat '' as "unknown", never as a value that can match another ''.
    """
    path = urlparse(url).path
    host = registrable(url)
    if host == "arxiv.org":
        match = _ARXIV_PATH_RE.match(path)
        if match:
            return f"arxiv:{match.group(1)}"
    elif host == "doi.org":
        match = _ARXIV_DOI_RE.match(path)
        if match:
            return f"arxiv:{match.group(1)}"
    return ""


def same_document(a: str, b: str) -> bool:
    """True when two URLs are known forms of the same document.

    Unknown forms never match, including two unknowns: an empty id means "no
    rule", not "no document".
    """
    ida = document_id(a)
    return bool(ida) and ida == document_id(b)
```

- [ ] **Step 4: Route both duplicate checks in enrich.py through one helper**

Add above `_build_enrichment`:

```python
def _duplicates_coverage(url: str, coverage: str | None) -> bool:
    """True when a candidate source is really the coverage again.

    Two ways that happens: the outlet citing itself (same site), and one
    document reached through two domains' URL forms (an arXiv paper and its
    10.48550 DOI). Both publish the reader the same page twice under two
    labels, so both are rejected here rather than in the caller.
    """
    if not url or not coverage:
        return False
    return (sourcing.same_site(url, coverage)
            or sourcing.same_document(url, coverage))
```

Then in `_build_enrichment` replace the model-pick guard:

```python
    # A "source" that is really the coverage again -- the same site, or the
    # same document under another domain's URL form.
    if _duplicates_coverage(original, coverage):
        original = None
```

and the guard inside the existing deterministic fallback loop:

```python
    if original is None:
        for candidate in material.attributions:
            if candidate.domain_match and not _duplicates_coverage(
                candidate.url, coverage
            ):
                original = candidate.url
                break
```

(Task 3 replaces that whole loop; routing it through the helper now keeps the
two guards from drifting apart in the meantime.)

- [ ] **Step 5: Run the tests to verify they pass**

```bash
.venv/Scripts/python.exe -m pytest tests/test_sourcing.py tests/test_spec_invariants.py tests/test_enrich.py -v
```

Expected: PASS, including the existing `test_enrich_cluster_applies_arxiv_rewrite_to_source` (which has no coverage URL, so the new guard cannot fire on it). The two `xfail(strict=True)` tests must still XFAIL.

- [ ] **Step 6: Commit**

```bash
git add src/cybersauce/pipeline/sourcing.py src/cybersauce/pipeline/enrich.py tests/test_sourcing.py tests/test_spec_invariants.py
git commit -m "fix(enrich): reject a source that is the coverage under another URL form"
```

---

### Task 3: P2 — R6's deterministic fallback, scoped by provenance

**Files:**
- Modify: `src/cybersauce/pipeline/enrich.py` (new `_deterministic_source`, call site in `_build_enrichment`)
- Modify: `tests/test_spec_invariants.py` (remove one `xfail` marker, add four tests)

**Interfaces:**
- Consumes: `SourceCandidate.origin` (Task 1), `_duplicates_coverage` (Task 2).
- Produces: `enrich._deterministic_source(attributions: list[sourcing.SourceCandidate], coverage: str | None) -> str | None`.

- [ ] **Step 1: Write the failing tests**

In `tests/test_spec_invariants.py`, **delete the entire `@pytest.mark.xfail(...)` decorator** above `test_inv_sf_r6_deterministic_fallback_requires_exactly_one_candidate`, leaving the test function itself untouched. Then append:

```python
def test_inv_sf_r6_tier1_takes_a_lone_source_cited_by_the_coverage(
        tmp_path, monkeypatch):
    """[SP P2] One domain-matched candidate in the coverage's own citations is
    unambiguous, so R6 takes it without the model."""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    client = _pages({"corp.test": CLAROTY})
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url == "https://claroty.test/team82.pdf"


def test_inv_sf_r6_tier2_reaches_a_source_cited_by_another_page(
        tmp_path, monkeypatch):
    """[SP P2] The coverage cites nobody; one domain-matched candidate exists
    elsewhere in the pool. Provenance RANKS, it does not veto, so tier 2 takes
    it -- this is the population the retired invariant would have nulled."""
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "brave.com" in url:
            return httpx.Response(200, json={"web": {"results": [
                {"url": "https://other.test/a", "title": "t", "description": "d"}]}})
        if "other.test" in url:
            return httpx.Response(200, text=CLAROTY,
                                  headers={"content-type": "text/html"})
        return httpx.Response(200, text="<p>coverage body, cites nobody</p>",
                              headers={"content-type": "text/html"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url == "https://claroty.test/team82.pdf"


def test_inv_sf_r6_tier1_ambiguity_does_not_fall_through_to_tier2(
        tmp_path, monkeypatch):
    """[SP P2] Two candidates cited by the coverage is the case R6 leaves to
    the model. Widening to the pool would pick from a MORE ambiguous set."""
    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "key")
    two = ("<p>According to Claroty's report "
           "<a href='https://claroty.test/a.pdf'>one</a> the risk is high.</p>"
           "<p>According to Microsoft's report "
           "<a href='https://microsoft.test/b'>two</a> the risk is high.</p>")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "brave.com" in url:
            return httpx.Response(200, json={"web": {"results": [
                {"url": "https://other.test/a", "title": "t", "description": "d"}]}})
        if "other.test" in url:
            return httpx.Response(200, text=CLAROTY,
                                  headers={"content-type": "text/html"})
        return httpx.Response(200, text=two, headers={"content-type": "text/html"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url is None


def test_inv_sf_r6_a_path_only_match_does_not_suppress_a_domain_match():
    """[SP P2, SF R4] Counting is over domain_match. A path-only candidate has
    a measured false-positive rate, so letting it count as competition would
    let noise suppress a genuine find."""
    domain_hit = sourcing.SourceCandidate(
        url="https://claroty.test/a.pdf", anchor="a", sentence="s",
        entity="Claroty", corroborated=True, domain_match=True,
        origin="https://corp.test/story")
    path_hit = sourcing.SourceCandidate(
        url="https://rival.test/our-response-to-the-tanstack-worm", anchor="b",
        sentence="s", entity="TanStack", corroborated=True, domain_match=False,
        origin="https://corp.test/story")
    got = enrich._deterministic_source([domain_hit, path_hit],
                                       "https://corp.test/story")
    assert got == "https://claroty.test/a.pdf"
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
.venv/Scripts/python.exe -m pytest tests/test_spec_invariants.py -k "r6" -v
```

Expected: `test_inv_sf_r6_deterministic_fallback_requires_exactly_one_candidate` FAILS (it now runs unguarded and the code still picks the first domain match), `..._tier1_ambiguity_...` FAILS, `..._a_path_only_match_...` FAILS with `AttributeError: module ... has no attribute '_deterministic_source'`. The two tier-taking tests may already pass — that is fine, they are regression guards.

- [ ] **Step 3: Write the two-tier fallback**

Add above `_build_enrichment` in `src/cybersauce/pipeline/enrich.py`:

```python
def _deterministic_source(
    attributions: list[sourcing.SourceCandidate], coverage: str | None
) -> str | None:
    """SF R6, scoped by provenance: take a source without the model only when
    the field is UNAMBIGUOUS -- exactly one domain-matched candidate.

    Tier 1 is the chosen coverage's own citations, which is the frame the
    2026-08-03 spec was written in and the scope that makes "exactly one"
    common rather than rare. One article cites zero, one or two off-host
    attributed documents; the pooled field across every page read for a story
    is routinely larger, and the 2026-08-31 syndication/R5 and input-coverage
    work made it larger still. Implementing "exactly one" against the pool
    would have turned every recall gain into a source-rate loss.

    Tier 2 is the pooled field, reached only when tier 1 is EMPTY, never when
    it is ambiguous. Two corroborated candidates cited by the coverage itself
    is exactly the case R6 leaves to the model, and widening the field there
    could only produce a less grounded pick from a more ambiguous set. Tier 2
    exists because provenance RANKS and never vetoes: on the 2026-08-31 corpus
    only 22% of published sources ever passed through the citation channel, so
    a coverage-only rule would have nulled the other 78% and breached both
    source-rate floors.

    Counting is over domain_match, not `corroborated`. R4's measurement
    narrowed the trusted set to domain matches, so a path-only candidate --
    a class with a measured false-positive rate (TanStack matching a rival's
    URL slug) -- neither wins the pick nor suppresses a genuine one.
    """
    usable = [c for c in attributions
              if c.domain_match and not _duplicates_coverage(c.url, coverage)]
    key = _normalize(coverage) if coverage else ""
    own = [c for c in usable if key and c.origin and _normalize(c.origin) == key]
    if own:
        return own[0].url if len(own) == 1 else None
    return usable[0].url if len(usable) == 1 else None
```

- [ ] **Step 4: Call it**

In `_build_enrichment`, replace the whole deterministic fallback block (the
comment and loop introduced in Task 2 Step 4) with:

```python
    # The model declined but an article named a source outright: take it, and
    # only when the field is unambiguous -- see _deterministic_source.
    if original is None:
        original = _deterministic_source(material.attributions, coverage)
```

- [ ] **Step 5: Run the tests to verify they pass**

```bash
.venv/Scripts/python.exe -m pytest tests/test_spec_invariants.py tests/test_enrich.py -v
```

Expected: PASS, including the previously-xfailing R6 test now running as an
ordinary test, and the existing `test_inv_feed_raw_html_is_mined_for_attributed
_sources` (one candidate whose origin is the row link, which is the coverage —
tier 1, exactly one). `test_inv_published_source_is_attributed_by_the_chosen
_coverage` must still XFAIL; Task 6 retires it.

- [ ] **Step 6: Commit**

```bash
git add src/cybersauce/pipeline/enrich.py tests/test_spec_invariants.py
git commit -m "fix(enrich): scope R6's deterministic pick to the coverage's own citations"
```

---

### Task 4: P3 + P4 — carry provenance to render, and fix `_best_row`'s signature

**Files:**
- Modify: `src/cybersauce/pipeline/enrich.py` (`Enrichment`, `_build_enrichment`)
- Modify: `src/cybersauce/pipeline/render.py:137-142` (`_best_row`), `render.py:170` (`story_block`)
- Test: `tests/test_render.py`, `tests/test_spec_invariants.py`

**Interfaces:**
- Consumes: `SourceCandidate.origin` (Task 1), `_deterministic_source` (Task 3).
- Produces:
  - `enrich.Enrichment.source_attributed_by: str | None` — origin of the published source when known, else `None`.
  - `render._best_row(cluster: Cluster, enrichment: Enrichment | None = None)` — the default keeps every existing caller working.

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_render.py`:

```python
def test_best_row_prefers_the_row_whose_article_yielded_the_source():
    """[SP P4, SF "Intra-run best-of"] 'Prefer the row whose article yielded an
    attributed source, tie-break by earliest.'"""
    rows = [
        {"key": "a", "title": "first", "link": "https://a.test/1", "summary": "",
         "raw_html": "", "source": "A"},
        {"key": "b", "title": "second", "link": "https://b.test/2", "summary": "",
         "raw_html": "", "source": "B"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a", "b"], rows=rows)
    e = Enrichment(headline="h", tldr="t", bullets=[], best_coverage_url=None,
                   original_source_url="https://vendor.test/adv",
                   source_attributed_by="https://b.test/2")
    assert render._best_row(cluster, e)["key"] == "b"


def test_best_row_ignores_an_attribution_no_row_carries():
    """A source attributed by a search result, not by any of our rows: fall
    through to the ordinary rule rather than returning nothing."""
    rows = [
        {"key": "a", "title": "first", "link": "https://a.test/1", "summary": "",
         "raw_html": "", "source": "A"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a"], rows=rows)
    e = Enrichment(headline="h", tldr="t", bullets=[], best_coverage_url=None,
                   original_source_url="https://vendor.test/adv",
                   source_attributed_by="https://elsewhere.test/x")
    assert render._best_row(cluster, e)["key"] == "a"


def test_best_row_without_enrichment_is_unchanged():
    """one_liner has no enrichment in hand; the default must keep today's rule."""
    rows = [
        {"key": "a", "title": "no link", "link": "", "summary": "", "raw_html": "",
         "source": "Aggregator"},
        {"key": "b", "title": "has link", "link": "https://outlet.test/story",
         "summary": "", "raw_html": "", "source": "Outlet"},
    ]
    cluster = Cluster(label="s", impact=9, kind="breach", cve_ids=[],
                      keys=["a", "b"], rows=rows)
    assert render._best_row(cluster)["key"] == "b"
    assert render._best_row(cluster, None)["key"] == "b"
```

Append to `tests/test_spec_invariants.py`:

```python
def test_inv_source_attributed_by_records_the_citing_page(tmp_path, monkeypatch):
    """[SP P3] The published enrichment records which page cited the source."""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    client = _pages({"corp.test": CLAROTY})
    monkeypatch.setattr(enrich, "synthesize",
                        lambda *a, **k: _llm(best_coverage_url="https://corp.test/story"))
    result = enrich.enrich_cluster(_cluster(), _enrich_config(tmp_path), client)
    assert result.original_source_url == "https://claroty.test/team82.pdf"
    assert result.source_attributed_by == "https://corp.test/story"


def test_inv_provenance_ranks_but_never_vetoes(tmp_path, monkeypatch):
    """[SP] The 2026-08-31 decision: 'Source:' means the primary document this
    story is about, not the document the coverage cites. A model pick the
    coverage does not cite still publishes, with no attributing page recorded.
    This is the assertion that REPLACES the retired invariant."""
    monkeypatch.delenv("BRAVE_SEARCH_API_KEY", raising=False)
    cluster = _cluster(summary="advisory at https://vendor.test/advisory")
    client = _pages({"corp.test": "<p>coverage body, cites nobody</p>"})
    monkeypatch.setattr(enrich, "synthesize", lambda *a, **k: _llm(
        best_coverage_url="https://corp.test/story",
        original_source_url="https://vendor.test/advisory"))
    result = enrich.enrich_cluster(cluster, _enrich_config(tmp_path), client)
    assert result.original_source_url == "https://vendor.test/advisory"
    assert result.source_attributed_by is None
```

- [ ] **Step 2: Run the tests to verify they fail**

```bash
.venv/Scripts/python.exe -m pytest tests/test_render.py -k best_row tests/test_spec_invariants.py -k "attributed_by or never_vetoes" -v
```

Expected: FAIL with `TypeError: Enrichment.__init__() got an unexpected keyword argument 'source_attributed_by'`.

- [ ] **Step 3: Add the field to `Enrichment`**

```python
@dataclass
class Enrichment:
    headline: str
    tldr: str
    bullets: list[str]
    best_coverage_url: str | None
    original_source_url: str | None
    sightings: list[Sighting] = field(default_factory=list)
    # The page whose citation produced original_source_url, when one did.
    # None for a source the model picked out of the candidate pool, which on
    # the 2026-08-31 corpus is most of them. Provenance ranks, it never
    # vetoes, so this is a record of evidence and not a condition of
    # publishing. render._best_row is its consumer.
    source_attributed_by: str | None = None
```

- [ ] **Step 4: Populate it in `_build_enrichment`**

Immediately after the deterministic-fallback call from Task 3, and **before**
`rewrite_url` runs (which would change `original` out from under the lookup):

```python
    # Look up the citing page BEFORE rewrite_url renames the URL.
    attributed_by = next(
        (c.origin for c in material.attributions
         if c.url == original and c.origin), None) if original else None

    page_links = [l for _, text in material.pages for l in extract_urls(text)]
    if original:
        original = sourcing.rewrite_url(original, page_links)
```

Then after both `_gate_recency` calls, so a dropped source drops its provenance
with it:

```python
    if original is None:
        attributed_by = None
```

And pass it to the constructor:

```python
    return Enrichment(
        headline=headline.strip(),
        tldr=tldr.strip(),
        bullets=bullets,
        best_coverage_url=coverage,
        original_source_url=original,
        sightings=sightings,
        source_attributed_by=attributed_by,
    )
```

- [ ] **Step 5: Fix `_best_row` and its `story_block` caller**

Replace `render.py:137-142` entirely:

```python
def _best_row(cluster: Cluster, enrichment: Enrichment | None = None):
    """Rows arrive earliest-first, so a stable scan gives the spec's
    "tie-break by earliest" for free -- never sort.

    SF "Intra-run best-of": "Prefer the row whose article yielded an attributed
    source, tie-break by earliest." That rule was unimplementable while the
    signature was _best_row(cluster): nothing in the arguments knew which
    article yielded the source, because enrichment pooled its candidates across
    every page it read and kept no origin. Enrichment.source_attributed_by is
    that missing fact.

    The `enrichment=None` default is what one_liner passes -- it has no
    enrichment in hand -- and it preserves the pre-existing rule exactly.
    """
    attributed = enrichment.source_attributed_by if enrichment else None
    if attributed:
        for row in cluster.rows:
            if row["link"] == attributed:
                return row
    # A linkless row yields a story block with nothing to click.
    for row in cluster.rows:
        if row["link"]:
            return row
    return cluster.rows[0]
```

In `story_block` (render.py:170) change the first line of the body:

```python
    row = _best_row(cluster, enrichment)
```

Leave `one_liner`'s `_best_row(cluster)` call untouched.

- [ ] **Step 6: Run the tests to verify they pass**

```bash
.venv/Scripts/python.exe -m pytest tests/test_render.py tests/test_spec_invariants.py tests/test_enrich.py -v
```

Expected: PASS, including the two pre-existing `_best_row` tests which call it
with one argument. `test_inv_published_source_is_attributed_by_the_chosen
_coverage` must still XFAIL.

- [ ] **Step 7: Commit**

```bash
git add src/cybersauce/pipeline/enrich.py src/cybersauce/pipeline/render.py tests/test_render.py tests/test_spec_invariants.py
git commit -m "feat(render): prefer the row whose article yielded the source"
```

---

### Task 5: P6 — show the model the citation edge

**Files:**
- Modify: `src/cybersauce/pipeline/enrich.py` (`_build_prompt` attribution block)
- Modify: `prompts/enrich.md`
- Test: `tests/test_spec_invariants.py`

**Interfaces:**
- Consumes: `SourceCandidate.origin` (Task 1).
- Produces: no new Python symbols; the rendered prompt gains a `cited by:` line per attributed candidate.

- [ ] **Step 1: Write the failing test**

Append to `tests/test_spec_invariants.py`:

```python
def test_inv_the_attribution_block_names_the_page_that_cited_each_link(tmp_path):
    """[SP P6] prompts/enrich.md told the model the block was 'extracted from
    the coverage's own citations'. It never was -- it pools every page read for
    the story. The model can only prefer the coverage's own citations if it can
    see which page cited what."""
    material = enrich.Material(
        pool=enrich.CandidatePool(paywalled_domains=[], published=set()),
        results=[], pages=[], page_dates={},
        attributions=[sourcing.SourceCandidate(
            url="https://claroty.test/team82.pdf", anchor="the full report",
            sentence="According to Claroty's report exposure is widespread.",
            entity="Claroty", corroborated=True, domain_match=True,
            origin="https://corp.test/story")])
    prompt = enrich._build_prompt(_cluster(), material, _enrich_config(tmp_path))
    assert "cited by: https://corp.test/story" in str(prompt)
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
.venv/Scripts/python.exe -m pytest tests/test_spec_invariants.py -k names_the_page -v
```

Expected: FAIL — `assert 'cited by: https://corp.test/story' in ...`.

- [ ] **Step 3: Render the origin into the block**

In `_build_prompt`:

```python
    # `cited by` is what lets the model act on the citation edge at all: the
    # block pools candidates from every page read for this story, so without
    # it the model cannot tell a source the coverage itself cited from one
    # some unrelated search hit cited.
    attribution_lines = "\n".join(
        f"- {c.url}\n  cited as: \"{c.anchor}\"\n  in: {c.sentence}"
        + (f"\n  names: {c.entity}" if c.corroborated else "")
        + (f"\n  cited by: {c.origin}" if c.origin else "")
        for c in material.attributions
    ) or "(none)"
```

- [ ] **Step 4: Correct the prompt's own description**

In `prompts/enrich.md`, change the `original_source_url` bullet from
`Prefer an entry from ATTRIBUTED SOURCE LINKS below, which were extracted from the coverage's own citations.`
to:

```
- "original_source_url": the primary document this story is reporting on — the vendor advisory, research report, CERT bulletin, paper, or filing. Prefer an entry from ATTRIBUTED SOURCE LINKS below; among those, strongly prefer one whose "cited by" page is the best_coverage_url you chose, since that is the document that coverage is actually reporting on. Choose FROM THE CANDIDATE URLS LIST ONLY. It must NOT be on the same site as best_coverage_url — an outlet linking its own earlier article is not a source. null when there is genuinely none.
```

and the block header from
`ATTRIBUTED SOURCE LINKS (extracted from the coverage's own citations):`
to:

```
ATTRIBUTED SOURCE LINKS (links cited as sources by pages read for this story, each labelled with the page that cited it):
```

- [ ] **Step 5: Run the test to verify it passes**

```bash
.venv/Scripts/python.exe -m pytest tests/test_spec_invariants.py tests/test_enrich.py -v
```

Expected: PASS. `test_inv_published_source_is_attributed_by_the_chosen_coverage`
must still XFAIL.

- [ ] **Step 6: Commit**

```bash
git add src/cybersauce/pipeline/enrich.py prompts/enrich.md tests/test_spec_invariants.py
git commit -m "feat(enrich): label each attributed link with the page that cited it"
```

---

### Task 6: retire the falsified invariant and re-measure

**Files:**
- Modify: `tests/test_spec_invariants.py` (remove one test, extend the module docstring)
- Modify: `docs/superpowers/specs/2026-08-03-source-first-enrichment-design.md` (note the supersession)

**Interfaces:**
- Consumes: everything above.
- Produces: a green suite with no `xfail` markers remaining in this file.

- [ ] **Step 1: Delete the falsified test**

Remove `test_inv_published_source_is_attributed_by_the_chosen_coverage` and its
`@pytest.mark.xfail(...)` decorator from `tests/test_spec_invariants.py`
entirely. It is replaced by `test_inv_provenance_ranks_but_never_vetoes` from
Task 4, which asserts the rule that actually holds.

- [ ] **Step 2: Record the retirement in the module docstring**

In the `Sources:` block at the bottom of the docstring, add:

```
  docs/superpowers/specs/2026-08-31-source-provenance-design.md            [SP]

Retired 2026-08-31: test_inv_published_source_is_attributed_by_the_chosen
_coverage asserted the SF frame that a published source is one the chosen
coverage cites. Falsified as a REQUIREMENT rather than fixed: measured over
440 published stories carrying both links, only 22% of sources ever passed
through the citation channel and 78% were picked from the candidate pool,
so enforcing it would have nulled most sources and breached both source-rate
floors. [SP] settles that `Source:` names the primary document a story is
about, not the document its coverage cites; provenance ranks and never
vetoes. test_inv_provenance_ranks_but_never_vetoes asserts the replacement.
```

- [ ] **Step 3: Point the superseded spec at its successor**

At the end of the `### R6` section of
`docs/superpowers/specs/2026-08-03-source-first-enrichment-design.md`, append:

```markdown
**Superseded in part, 2026-08-31.** R6's "exactly one" rule is implemented, but
scoped by provenance rather than against the pooled candidate field — see
`2026-08-31-source-provenance-design.md`. The same spec settles what a published
`Source:` link claims: the primary document the story is about, not the document
the chosen coverage cites. The frame this section is written in ("the article
names its own source") still governs *extraction*; it does not gate publication.
```

- [ ] **Step 4: Run the full suite**

```bash
.venv/Scripts/python.exe -m pytest -q
```

Expected: all tests pass, zero `xfailed`, zero `xpassed` (both markers in this
file are gone — one by fix, one by retirement).

- [ ] **Step 5: Re-measure the funnel**

```bash
.venv/Scripts/python.exe scripts/source_funnel.py --db state/cybersauce.db
```

Expected: the published-story source rates are unchanged from the pre-change
baseline (68.0% filtered non-CVE, 29.6% filtered CVE) — this script reports on
stories already recorded, so it is a regression check on the measurement path,
not on the new behavior. Record the output in the commit message. If either
rate has moved, stop: the script reads stored history and nothing in this
branch rewrites it, so a change means the measurement path broke.

- [ ] **Step 6: Commit**

```bash
git add tests/test_spec_invariants.py docs/superpowers/specs/2026-08-03-source-first-enrichment-design.md
git commit -m "test: retire the source-attribution invariant, falsified by measurement"
```

---

## Self-Review

**Spec coverage:** P1 → Task 1. P2 → Task 3. P3 → Task 4. P4 → Task 4. P5 → Task 2. P6 → Task 5. The spec's "Retired invariant" section → Task 6. Every "Testing" bullet in the spec maps to a named test above, except "Enrichment still degrades to the unenriched fallback on any failure", which is covered by the existing suite (`enrich_cluster`'s `except` is untouched by every task).

**Type consistency:** `SourceCandidate.origin: str` (Task 1) is read as `c.origin` in Tasks 3, 4, 5. `Enrichment.source_attributed_by: str | None` (Task 4) is read in `render._best_row` (Task 4). `_duplicates_coverage` (Task 2) is called in Task 3's `_deterministic_source`. `sourcing.same_document` (Task 2) is called only by `_duplicates_coverage`. Names are identical at every definition and use site.

**Ordering:** Task 2 deliberately writes the `_duplicates_coverage` guard into the loop Task 3 deletes, so the two duplicate checks cannot drift apart if the tasks land in separate sessions. Task 3 requires Task 1's `origin`. Task 4 requires Task 3's `_deterministic_source` call site. Task 6 requires Tasks 3 and 4.
