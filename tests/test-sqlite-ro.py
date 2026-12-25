#!/usr/bin/env python3
"""Offline test of forensics-answer.py's own SQLite reader (SqliteRO), used when Python has no sqlite3 module (as
FreeBSD's python package): it must read what sqlite3 reads - small and 64 KiB pages, rows on overflow pages, deep
trees, columns added later, deleted rows and rows still only in the -wal file - and the browser readers must give the
same answers through it.

Run: python3 -I -B tests/test-sqlite-ro.py   (prints "ok", or one FAIL line per broken case)
"""
import importlib.util, os, random, shutil, sqlite3, sys, tempfile

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
sys.argv = ["forensics-answer.py"]
spec = importlib.util.spec_from_file_location("fa", os.path.join(root, "forensics-answer.py"))
fa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fa)
fails = 0


def check(name, cond, out=""):
    global fails
    if not cond:
        fails += 1
        print(f"FAIL {name}" + (f"\n  {out}"[:2000] if out else ""))


def make(path, wal, ps):
    """A history database like Firefox's; returns its rows as sqlite3 reads them."""
    rnd = random.Random(ps + wal)
    con = sqlite3.connect(path)
    con.execute(f"pragma page_size={ps}")
    if wal:
        con.execute("pragma journal_mode=wal")
        con.execute("pragma wal_autocheckpoint=0")
    con.executescript("create table moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, last_visit_date INTEGER, frecency REAL);"
                      'create table "moz_historyvisits" (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, CONSTRAINT one UNIQUE (id));'
                      "create index visits_place on moz_historyvisits (place_id);")
    rows = []
    for i in range(1, 2001):
        rows.append((i, f"https://www.host{i}.test/" + "q" * rnd.choice([3, 400, 7000]),
                     rnd.choice([None, f"Page {i} é", "t" * 4500]), rnd.randint(-2 ** 40, 2 ** 52), rnd.random()))
    con.executemany("insert into moz_places values (?,?,?,?,?)", rows)
    con.executemany("insert into moz_historyvisits (place_id, visit_date) values (?,?)", [(r[0], r[3]) for r in rows[:300]])
    con.commit()
    con.execute("alter table moz_places add column note TEXT")
    con.execute("insert into moz_places (url, title, note) values ('https://added.test/', 'added', 'n')")
    con.execute("delete from moz_places where id % 9 = 0")
    con.commit()
    keep = None
    if wal:
        con.execute("insert into moz_places (url, title, last_visit_date) values ('https://www.search.test/?q=lantern+keys', 'search', 9e15)")
        con.commit()
        keep = path + ".keep"
        shutil.copyfile(path + "-wal", keep)   # closing checkpoints the WAL away: put it back after
    ref = [tuple(r) for r in con.execute("select rowid, * from moz_places")]
    vis = [tuple(r) for r in con.execute("select rowid, * from moz_historyvisits")]
    browse = None
    con.close()
    if keep:
        shutil.copyfile(keep, path + "-wal")
        os.remove(keep)
    return ref, vis


with tempfile.TemporaryDirectory() as d:
    for wal in (False, True):
        for ps in (512, 4096, 65536):
            db = os.path.join(d, f"w{int(wal)}p{ps}", "places.sqlite")
            os.makedirs(os.path.dirname(db))
            ref, vis = make(db, wal, ps)
            r = fa.SqliteRO(db)
            got = [(x["rowid"], x["id"], x["url"], x["title"], x["last_visit_date"], x["frecency"], x["note"]) for x in r.rows("moz_places")]
            check(f"wal={wal} page {ps}: every row as sqlite3 reads it", got == ref, f"{len(got)} rows, sqlite3 {len(ref)}")
            got = [(x["rowid"], x["id"], x["place_id"], x["visit_date"]) for x in r.rows("moz_historyvisits")]
            check(f"wal={wal} page {ps}: second table", got == vis)
            check(f"wal={wal} page {ps}: tables (an index is not one)", sorted(r.tables()) == ["moz_historyvisits", "moz_places"], str(sorted(r.tables())))

            # the browser readers: the same with sqlite3 and without it
            with_mod = (fa.history_urls(db), fa.history_entries(db), fa.ev_browser_rows(db), fa.ev_sqlite_lines(db))
            fa.named_homes = lambda q: ["/nohome"]
            fa.browser_dbs = lambda h, _db=db: [_db]
            terms_with = fa.s_search_terms("Which words did the user search for?")
            sys.modules["sqlite3"] = None   # as a Python without its sqlite3 module: import sqlite3 raises ImportError
            try:
                without = (fa.history_urls(db), fa.history_entries(db), fa.ev_browser_rows(db), fa.ev_sqlite_lines(db))
                terms_without = fa.s_search_terms("Which words did the user search for?")
            finally:
                sys.modules["sqlite3"] = sqlite3
            for name, a, b in zip(("history_urls", "history_entries", "ev_browser_rows"), with_mod, without):
                check(f"wal={wal} page {ps}: {name} without sqlite3", a == b, f"{len(a)} vs {len(b)}: {a[:2]} / {b[:2]}")
            a, b = with_mod[3], without[3]
            check(f"wal={wal} page {ps}: ev_sqlite_lines without sqlite3 (tables and counts)",
                  [l for l in a if not l.startswith("  ")] == [l for l in b if not l.startswith("  ")], "\n".join(a[:6] + ["--"] + b[:6]))
            check(f"wal={wal} page {ps}: s_search_terms without sqlite3", terms_with == terms_without, f"{terms_with} / {terms_without}")
            if wal:
                check("a row only in the -wal file is read", "https://www.search.test/?q=lantern+keys" in without[0])
                check("... and its search words found", terms_without[0] == ["lantern keys"], str(terms_without))

    one = os.path.join(d, "one", "places.sqlite")   # a history file with moz_places only (no visits table)
    os.makedirs(os.path.dirname(one))
    con = sqlite3.connect(one)
    con.execute("create table moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, last_visit_date INTEGER)")
    con.executemany("insert into moz_places (url, title, last_visit_date) values (?,?,?)",
                    [("https://www.harbour.test/staff", "Staff", 1802423462000000), ("https://wiki.lantern.test/how-to", "How to", 1802562110000000)])
    con.commit(); con.close()
    sys.modules["sqlite3"] = None
    try:
        rows = fa.ev_browser_rows(one)
    finally:
        sys.modules["sqlite3"] = sqlite3
    check("no visits table: each page's last visit, newest first", len(rows) == 2 and "wiki.lantern.test/how-to" in rows[0], str(rows))

    bad = os.path.join(d, "bad.sqlite")
    with open(bad, "wb") as f:
        f.write(b"not a database at all" * 50)
    try:
        fa.SqliteRO(bad)
        check("a file that is no SQLite database is refused", False)
    except ValueError:
        pass
    check("columns of CREATE TABLE", fa.sql_columns('CREATE TABLE "t" ("a b" INTEGER PRIMARY KEY, [c] TEXT, `d` REAL DEFAULT (1,2), PRIMARY KEY(c))')
          == (["a b", "c", "d"], 0))
    check("INTEGER PRIMARY KEY DESC is no rowid alias", fa.sql_columns("create table t (id integer primary key desc, x)")[1] is None)

print("ok" if not fails else f"{fails} failed")
sys.exit(1 if fails else 0)
