#!/usr/bin/env python3
"""Find pre-attack copies of files that method E cannot fully restore.

Sources:
  1. Synology Drive view (versions of the home folder), matched by path (Drive keeps
     the ransomware's rename as a new version of the same node).
  2. Any file anywhere (Drive versions, other shares' fully restorable or plain files),
     matched by original name + exact original size.

Usage:
  drive_match.py SHARE.sqlite...                       (no Synology Drive: source 2 only)
  drive_match.py --view-db view-db.sqlite --file-db file-db.sqlite \
                 --home-db homes.sqlite --home-prefix /alice  SHARE.sqlite...
    view-db / file-db  Synology Drive databases, extracted from the volume with extract.py
                       (@synologydrive/@sync/view/<n>/view-db.sqlite, .../file/<uuid>/file-db.sqlite)
    home-db            share DB that holds the Drive-synced folder (usually "homes")
    home-prefix        path of that Drive root inside the share, e.g. /alice for homes/alice
Writes table `alt` into each share db: ino, source ('drive'/'drive_name'/'copy'), file_id, md5, src_path.
"""
import argparse, os, sqlite3, sys
from collections import defaultdict

ALPHA = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"


def repo_path(file_id):
    digits = []
    n = file_id
    while True:
        digits.append(ALPHA[n % 64]); n //= 64
        if n == 0:
            break
    digits.reverse()
    return "/@sync/repo/" + "/".join(digits[:-1]) + ("/" if len(digits) > 1 else "") + "." + digits[-1]


def ro(path):
    return sqlite3.connect(f"file:{path}?immutable=1", uri=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dbs", nargs="+", help="share DBs (analyze.py has run on them)")
    ap.add_argument("--view-db"); ap.add_argument("--file-db")
    ap.add_argument("--home-db"); ap.add_argument("--home-prefix")
    a = ap.parse_args()
    use_drive = bool(a.view_db)
    if use_drive and not (a.file_db and a.home_db and a.home_prefix):
        ap.error("--view-db needs --file-db, --home-db and --home-prefix")
    home_db, home_prefix = (a.home_db, a.home_prefix.rstrip("/")) if use_drive else (None, None)
    dbs = list(dict.fromkeys(([home_db] if home_db else []) + a.dbs))
    if use_drive:
        v = ro(a.view_db)
        fhash = dict(ro(a.file_db).execute("SELECT file_id, hash FROM file_table"))
    else:
        fhash = {}

    # attack start = earliest ctime of an encrypted inode in any share
    attack = min(sqlite3.connect(d).execute(
        "SELECT min(i.ctime) FROM files f JOIN inodes i ON i.ino=f.ino WHERE f.status!='PLAIN'").fetchone()[0] or 1 << 62
        for d in dbs)
    print(f"attack start (epoch): {attack}", file=sys.stderr)

    nodes = {nid: (pid, name) for nid, pid, name in v.execute("SELECT node_id, parent_id, name FROM node_table")} \
        if use_drive else {}
    cache = {1: ""}

    def npath(nid, depth=0):
        if nid in cache:
            return cache[nid]
        if nid not in nodes or depth > 200:
            return None
        pid, name = nodes[nid]
        pp = npath(pid, depth + 1)
        cache[nid] = None if pp is None else pp + "/" + name
        return cache[nid]

    by_path = {}
    for nid in nodes:
        p = npath(nid)
        if p is not None:
            by_path[p.lower()] = nid  # Drive names are case-insensitive

    pre = defaultdict(list)           # node_id -> [(ctime, file_id, size, name)] before the attack
    by_name_size = {}                 # (name.lower(), size) -> file_id
    by_parent_stem = defaultdict(list)  # (parent node, stem.lower()) -> [(ctime, file_id, size, name)]
    by_stem_encsize = {}              # (stem.lower(), size the encrypted file would have) -> (file_id, size, name)
    versions = v.execute("SELECT node_id, parent_id, ctime, file_id, file_size, file_name FROM version_table "
                         "WHERE file_type=0") if use_drive else []
    for nid, pid, ctime, fid, size, name in versions:
        if ctime < attack and fid:
            pre[nid].append((ctime, fid, size, name))
            by_name_size.setdefault((name.lower(), size), fid)
            stem, ext = os.path.splitext(name)
            by_parent_stem[(pid, stem.lower())].append((ctime, fid, size, name))
            by_stem_encsize.setdefault((stem.lower(), size + 50 + len(ext.encode())), (fid, size, name))

    # other copies on the NAS itself: fully restorable or plain files, by original name + size
    nas_copies = {}
    for d in dbs:
        for opath, size, status in sqlite3.connect(d).execute(
                "SELECT orig_path, coalesce(orig_size, cur_size), status FROM files WHERE status IN ('PLAIN','E_OK')"):
            name = opath.rsplit(b"/", 1)[-1].decode("utf-8", "surrogateescape").lower()
            nas_copies.setdefault((name, size), (os.path.basename(d), opath))

    for d in dbs:
        con = sqlite3.connect(d)
        con.executescript("DROP TABLE IF EXISTS alt; CREATE TABLE alt(ino INTEGER PRIMARY KEY, source TEXT, "
                          "file_id INT, md5 TEXT, src_db TEXT, src_path BLOB, size INT, name TEXT);")
        lost = con.execute("SELECT ino, path, orig_path, orig_size, status, ext, cur_size FROM files "
                           "WHERE status IN ('E_MISSING','INLINE','FOOTER_BAD')").fetchall()
        stats = defaultdict(int)
        rows = []
        for ino, path, opath, osize, status, ext, csize in lost:
            p = path.decode("utf-8", "surrogateescape")
            enc_stem = os.path.basename(p)[:-4].lower() if p.lower().endswith((".nsm", ".hrr")) else None
            hit = None

            def fits(size, name):
                if osize is not None:
                    return size == osize and os.path.splitext(name)[1].lower() == (ext or "").lower()
                return size + 50 + len(os.path.splitext(name)[1].encode()) == csize

            if d == home_db and p.startswith(home_prefix):
                rel = p[len(home_prefix):]
                nid = by_path.get(rel.lower())
                if nid and pre.get(nid):                       # renamed in place: same node
                    c = [x for x in pre[nid] if fits(x[2], x[3])]
                    if c:
                        ctime, fid, size, name = max(c)
                        hit = ("drive", fid, fhash.get(fid), None, None, size, name)
                pnode = by_path.get(os.path.dirname(rel).lower()) if os.path.dirname(rel) != "/" else 1
                if not hit and pnode and enc_stem is not None:  # re-created: old node in same folder
                    c = [x for x in by_parent_stem.get((pnode, enc_stem), []) if fits(x[2], x[3])]
                    if c:
                        ctime, fid, size, name = max(c)
                        hit = ("drive", fid, fhash.get(fid), None, None, size, name)
            name = (opath or path).rsplit(b"/", 1)[-1].decode("utf-8", "surrogateescape")
            if not hit and osize is None and enc_stem is not None:
                x = by_stem_encsize.get((enc_stem, csize))
                if x:
                    hit = ("drive_name", x[0], fhash.get(x[0]), None, None, x[1], x[2])
            if not hit and osize is not None:
                fid = by_name_size.get((name.lower(), osize))
                if fid:
                    hit = ("drive_name", fid, fhash.get(fid), None, None, osize, name)
                elif (name.lower(), osize) in nas_copies:
                    sdb, sp = nas_copies[(name.lower(), osize)]
                    hit = ("copy", None, None, sdb, sp, osize, name)
            stats[(status, hit[0] if hit else "none")] += 1
            if hit:
                rows.append((ino,) + hit)
        con.executemany("INSERT INTO alt VALUES (?,?,?,?,?,?,?,?)", rows)
        if use_drive and d == home_db:
            # cross-check material: Drive pre-attack versions of files that method E restores fully
            con.executescript("DROP TABLE IF EXISTS alt_ok; CREATE TABLE alt_ok(ino INTEGER PRIMARY KEY, file_id INT, size INT);")
            ok_rows = []
            for ino, path, osize, ext in con.execute(
                    "SELECT ino, path, orig_size, ext FROM files WHERE status='E_OK'").fetchall():
                p = path.decode("utf-8", "surrogateescape")
                if not p.startswith(home_prefix):
                    continue
                rel = p[len(home_prefix):]
                ok = lambda x: x[2] == osize and os.path.splitext(x[3])[1].lower() == (ext or "").lower()
                c = [x for x in pre.get(by_path.get(rel.lower()), []) if ok(x)]
                if not c and rel.lower().endswith((".nsm", ".hrr")):
                    pnode = by_path.get(os.path.dirname(rel).lower()) if os.path.dirname(rel) != "/" else 1
                    c = [x for x in by_parent_stem.get((pnode, os.path.basename(rel)[:-4].lower()), []) if ok(x)]
                if c:
                    ok_rows.append((ino, max(c)[1], osize))
            con.executemany("INSERT INTO alt_ok VALUES (?,?,?)", ok_rows)
            print(f"   (E_OK files with a pre-attack Drive version for cross-checking: {len(ok_rows)})")
        con.commit()
        print(f"== {os.path.basename(d)}")
        for k in sorted(stats):
            print(f"   {k[0]:11} {k[1]:6} {stats[k]:>8}")


if __name__ == "__main__":
    main()
