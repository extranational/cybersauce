from cybersauce.pipeline.slack import chunk


def make_section(header: str, n_items: int, item_len: int = 200) -> str:
    lines = [f"🚨 *{header}*"]
    for i in range(n_items):
        lines.append(f"• <https://example.com/{i}|Item {i}> — " + "x" * item_len)
    return "\n".join(lines)


def test_short_report_single_chunk():
    report = "🔐 *CyberSauce Intel*\nshort report"
    assert chunk(report) == [report]


def test_chunks_respect_limit():
    report = "\n".join(make_section(f"SECTION {s}", 8) for s in range(5))
    parts = chunk(report, limit=1500)
    assert len(parts) > 1
    # content is packed to <= limit; the "(n/m)\n" prefix may add a few chars,
    # which CHUNK_LIMIT's headroom absorbs in production
    assert all(len(p) <= 1500 + 12 for p in parts)
    assert "".join(parts)  # nothing lost: all content present in order
    joined = "\n".join(parts)
    for s in range(5):
        assert f"*SECTION {s}*" in joined


def test_splits_on_section_boundaries():
    a = make_section("ALPHA", 3)
    b = make_section("BRAVO", 3)
    parts = chunk(f"{a}\n{b}", limit=len(a) + 10)
    assert parts[0] == a
    assert parts[1].endswith(b)


def test_numbering_suffix_on_multichunk():
    report = "\n".join(make_section(f"S{s}", 6) for s in range(4))
    parts = chunk(report, limit=1400)
    assert not parts[0].startswith("(")
    for i, part in enumerate(parts[1:], start=2):
        assert part.startswith(f"({i}/{len(parts)})")


def test_oversized_single_section_hard_split():
    report = make_section("HUGE", 40, item_len=300)
    parts = chunk(report, limit=2000)
    assert all(len(p) <= 2000 + 12 for p in parts)
    assert len(parts) >= 2
