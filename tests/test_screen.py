"""The screen stub's contract: it promotes, and it is the only promoter."""
import inspect

from cybersauce import screen, store

from conftest import make_item


def test_stub_promotes_items(conn):
    keys = store.insert_raw_items(conn, [make_item(1), make_item(2)])
    vetted = screen.screen_items(conn, keys)
    assert vetted == keys
    rows = conn.execute("SELECT status FROM items").fetchall()
    assert all(r["status"] == "vetted" for r in rows)


def test_screen_only_touches_raw_rows(conn):
    keys = store.insert_raw_items(conn, [make_item(1)])
    with conn:
        conn.execute("UPDATE items SET status = 'quarantined'")
    screen.screen_items(conn, keys)
    row = conn.execute("SELECT status FROM items").fetchone()
    assert row["status"] == "quarantined"  # promotion never resurrects


def test_write_barrier_promote_functions_are_private():
    """The raw->vetted write path must stay module-private in store, and no
    module outside cybersauce.screen may import it."""
    public = [n for n in dir(store) if not n.startswith("_")]
    assert not any("promote_items" in n for n in public if "candidates" not in n)
    for name in ("_promote_items", "_promote_observations", "_promote_candidate_items"):
        assert hasattr(store, name)
    # screen is the sole caller
    source = inspect.getsource(screen)
    assert "_promote_items" in source

    import pathlib

    pkg_root = pathlib.Path(store.__file__).parent
    offenders = []
    for py in pkg_root.rglob("*.py"):
        if py.parent.name == "screen":
            continue
        if py.name == "store.py":
            continue
        text = py.read_text(encoding="utf-8")
        if "_promote_" in text:
            offenders.append(py.name)
    assert offenders == []
