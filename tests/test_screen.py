"""The screen's contract: it promotes, and it is the only status writer."""
import inspect

from cybersauce import screen, store

from conftest import make_config, make_item


def test_screen_promotes_benign_items(conn):
    keys = store.insert_raw_items(conn, [make_item(1), make_item(2)])
    vetted = screen.screen_items(conn, keys, make_config())
    assert vetted == keys
    rows = conn.execute("SELECT status FROM items").fetchall()
    assert all(r["status"] == "vetted" for r in rows)


def test_screen_only_touches_raw_rows(conn):
    keys = store.insert_raw_items(conn, [make_item(1)])
    with conn:
        conn.execute("UPDATE items SET status = 'quarantined'")
    screen.screen_items(conn, keys, make_config())
    row = conn.execute("SELECT status FROM items").fetchone()
    assert row["status"] == "quarantined"  # promotion never resurrects


def test_write_barrier_status_functions_are_private():
    """The raw->vetted->quarantined write path must stay module-private in
    store, and no module outside cybersauce.screen may reference it."""
    public = [n for n in dir(store) if not n.startswith("_")]
    assert not any("promote_items" in n for n in public if "candidates" not in n)
    assert not any("release" in n for n in public)
    for name in (
        "_promote_items",
        "_promote_observations",
        "_promote_candidate_items",
        "_release_quarantined",
    ):
        assert hasattr(store, name)
    # screen is the sole caller
    source = inspect.getsource(screen)
    assert "_promote_items" in source
    assert "_release_quarantined" in source

    import pathlib

    pkg_root = pathlib.Path(store.__file__).parent
    offenders = []
    for py in pkg_root.rglob("*.py"):
        if py.parent.name == "screen":
            continue
        if py.name == "store.py":
            continue
        text = py.read_text(encoding="utf-8")
        if "_promote_" in text or "_release_" in text:
            offenders.append(py.name)
    assert offenders == []
