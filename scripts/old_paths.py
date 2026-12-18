#!/usr/bin/env python3
"""Build full paths for the deleted inodes that scan_old.py found.

Usage:
  old_paths.py <old.sqlite> OWNER=NAME=share.sqlite ...     e.g. 259=Shared=/root/db/259.sqlite

  OWNER          subvolume id (same as given to scan_old.py)
  NAME           share name, only used in the summary
  share.sqlite   scan_tree.py DB of that subvolume: parents that still exist get their
                 current path from it

Adds table `deleted(owner, ino, path, size, mode, mtime, otime, transid)` to old.sqlite
(path = b"<unknown parent>/name" if the folder chain is lost) and prints the deleted
files grouped by top-level folder, so you can see what is there before recovering.
"""
import collections, os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import build_paths


def main():
    old_db, *specs = sys.argv[1:]
    if not specs:
        sys.exit(__doc__)
    old = sqlite3.connect(old_db)
    share, cur_path, cur_inos = {}, {}, {}
    for s in specs:
        o, name, db = s.split("=", 2)
        o = int(o)
        share[o] = name
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        cur_path[o] = build_paths(con)
        cur_inos[o] = {r[0] for r in con.execute("SELECT ino FROM inodes")}

    ref = {}
    for o, ino, parent, name, gen in old.execute("SELECT owner, ino, parent, name, gen FROM refs ORDER BY gen"):
        ref[(o, ino)] = (parent, bytes(name))          # newest leaf generation wins
    info = {}
    for o, ino, size, mode, mtime, otime, tid in old.execute(
            "SELECT owner, ino, size, mode, mtime, otime, transid FROM inodes ORDER BY gen"):
        info[(o, ino)] = (size, mode, mtime, otime, tid)

    cache = {}

    def path(o, ino, depth=0):
        k = (o, ino)
        if k in cache:
            return cache[k]
        if ino == 256:
            return b""
        if o in cur_inos and ino in cur_inos[o]:
            p = cur_path[o](ino)                        # parent still exists
        elif k in ref and depth < 100:
            pp = path(o, ref[k][0], depth + 1)
            p = None if pp is None else pp + b"/" + ref[k][1]
        else:
            p = None
        cache[k] = p
        return p

    old.executescript("DROP TABLE IF EXISTS deleted; CREATE TABLE deleted(owner INT, ino INT, path BLOB, size INT, "
                      "mode INT, mtime INT, otime INT, transid INT, PRIMARY KEY(owner, ino))")
    rows = []
    for (o, ino), (size, mode, mtime, otime, tid) in info.items():
        p = path(o, ino)
        if p is None:
            p = b"<unknown parent>/" + ref.get((o, ino), (0, b"?"))[1]
        rows.append((o, ino, p, size, mode, mtime, otime, tid))
    old.executemany("INSERT OR REPLACE INTO deleted VALUES (?,?,?,?,?,?,?,?)", rows)
    old.commit()

    files = [r for r in rows if (r[4] or 0) & 0o170000 == 0o100000]
    print(f"deleted inodes with metadata: {len(rows)}, regular files: {len(files)}, "
          f"unknown folder: {sum(1 for r in files if r[2].startswith(b'<unknown'))}")
    n, gb = collections.Counter(), collections.Counter()
    for r in files:
        k = (share.get(r[0], str(r[0])), b"/".join(r[2].split(b"/")[:3]).decode(errors="replace"))
        n[k] += 1
        gb[k] += r[3] or 0
    print("deleted files by folder (top 40 by size):")
    for k, _ in gb.most_common(40):
        print(f"  {gb[k]/1e9:8.2f} GB {n[k]:>7}  {k[0]:14} {k[1]}")


if __name__ == "__main__":
    main()
