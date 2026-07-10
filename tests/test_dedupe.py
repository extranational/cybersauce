from datetime import datetime, timedelta, timezone

from cybersauce.pipeline.dedupe import filter_new, item_key, load_seen_cache
from cybersauce.state import save_json, state_path


def make_item(link="https://example.com/story", title="A Story", source="Feed"):
    from cybersauce.models import Item

    return Item(source=source, title=title, link=link, summary="", raw_html="", published=None)


def test_utm_params_stripped():
    a = make_item("https://example.com/story?utm_source=rss&utm_medium=feed")
    b = make_item("https://example.com/story")
    assert item_key(a) == item_key(b)


def test_fragment_and_slash_variants_collide():
    variants = [
        "https://example.com/story",
        "https://example.com/story/",
        "https://example.com/story#comments",
        "HTTPS://EXAMPLE.COM/story",
    ]
    keys = {item_key(make_item(v)) for v in variants}
    assert len(keys) == 1


def test_title_fallback_when_no_link():
    a = make_item(link="", title="Same Headline")
    b = make_item(link="", title="same headline  ")
    assert item_key(a) == item_key(b)
    assert item_key(a).startswith("title:")


def test_filter_new_and_second_pass_quiet():
    items = [make_item(f"https://example.com/{i}") for i in range(3)]
    cache: dict = {}
    new_items, pending = filter_new(items, cache)
    assert len(new_items) == 3 and len(pending) == 3
    cache.update(pending)
    again, pending2 = filter_new(items, cache)
    assert again == [] and pending2 == {}


def test_same_run_cross_feed_duplicate_collapsed():
    # Two feeds carrying the same story in one batch: post it once.
    items = [
        make_item("https://example.com/story", source="Feed A"),
        make_item("https://example.com/story?utm_source=rss", source="Feed B"),
    ]
    new_items, pending = filter_new(items, {})
    assert len(new_items) == 1 and len(pending) == 1


def test_expiry_prunes(tmp_path):
    now = datetime.now(timezone.utc)
    save_json(
        state_path(tmp_path, "seen_cache.json"),
        {
            "https://old.example/1": {"seen_at": (now - timedelta(days=15)).isoformat()},
            "https://new.example/2": {"seen_at": (now - timedelta(days=1)).isoformat()},
        },
    )
    cache = load_seen_cache(tmp_path)
    assert list(cache) == ["https://new.example/2"]


def test_missing_or_corrupt_cache_is_empty(tmp_path):
    assert load_seen_cache(tmp_path) == {}
    state_path(tmp_path, "seen_cache.json").parent.mkdir(exist_ok=True)
    state_path(tmp_path, "seen_cache.json").write_text("{corrupt", encoding="utf-8")
    assert load_seen_cache(tmp_path) == {}
