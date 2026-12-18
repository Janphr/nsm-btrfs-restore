#!/usr/bin/env python3
"""Recover deleted files found by scan_old.py (old Btrfs metadata leaves).

Usage:
  recover_deleted.py <old.sqlite> <chunk.txt> <device> <manifest.sqlite> <outdir> [--dry-run] \
                     OWNER=NAME=share.sqlite ...      e.g. 306=homes=/root/db/306.sqlite

Run old_paths.py first (it adds table `deleted` to old.sqlite).
For every deleted regular file (system folders and @eaDir thumbnails skipped):
  - skipped if a file with the same name and size was already restored (manifest table done)
  - pieces from the newest extent items found; incomplete extent lists are skipped
  - written to <outdir>/<share>/<path> if its header matches its type (or the type has no
    known signature), else to <outdir>/_suspect/<share>/<path>
  - files whose original name equals that of a file restore.py could not recover (table lost)
    are counted as "lost tiny file found"
Writes <outdir>/_recovered.sqlite (one row per file). Read-only on the device.
"""
import os, sqlite3, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btrfsmap import ChunkMap, read_src
from analyze import file_segments, header_ok
from extract import plain_pieces
from restore import write_pieces, read_range

SKIP = (b"/@eaDir/", b"/@database/", b"/@appstore/", b"/@docker/", b"/@tmp/", b"/@sharesnap/",
        b"/SYNO@.fileindexdb/", b"/@synologydrive/", b"/@S2S/", b"/.@__thumb/")


def main():
    args = [a for a in sys.argv[1:] if a != "--dry-run"]
    dry = "--dry-run" in sys.argv
    old_db, chunk, dev, manifest, outdir, *specs = args
    cmap = ChunkMap(chunk); fd = os.open(dev, os.O_RDONLY)
    old = sqlite3.connect(old_db)
    man = sqlite3.connect(f"file:{manifest}?mode=ro", uri=True)
    have = {(os.path.basename(bytes(o)).lower(), s) for o, s in man.execute("SELECT out, size FROM done")}
    shares, lost_names = {}, set()
    for s in specs:
        o, name, db = s.split("=", 2)
        shares[int(o)] = name
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        lost_inos = {r[0] for r in man.execute("SELECT ino FROM lost WHERE share=?", (name,))}
        for ino, opath in con.execute("SELECT ino, orig_path FROM files WHERE orig_path IS NOT NULL"):
            if ino in lost_inos:
                lost_names.add((int(o), bytes(opath)))
    if not dry:
        os.makedirs(outdir, exist_ok=True)
        rec = sqlite3.connect(os.path.join(outdir, "_recovered.sqlite"))
        rec.execute("CREATE TABLE IF NOT EXISTS rec(owner INT, ino INT, path BLOB, out BLOB, size INT, md5 TEXT, "
                    "status TEXT, PRIMARY KEY(owner, ino))")

    stat, gb = collections.Counter(), collections.Counter()
    stat_f, gb_f = collections.Counter(), collections.Counter()
    rows = old.execute("SELECT owner, ino, path, size, mode, mtime, otime FROM deleted").fetchall()
    for owner, ino, path, size, mode, mtime, otime in rows:
        path = bytes(path)
        if owner not in shares or (mode or 0) & 0o170000 != 0o100000:
            continue
        if path.startswith(b"<unknown"):          # folder chain lost: keep the name, park it
            name = os.path.basename(path)
            path = b"/_unknown_folder/" + (name if name not in (b"?", b"") else b"ino%d" % ino)
            if name.startswith(b"SYNO") or name in (b"?", b""):
                path = b"<unknown>"
        if any(s in path + b"/" for s in SKIP) or path.startswith(b"<unknown"):
            k = "skipped (system/thumbnail/unknown folder)"
        elif (os.path.basename(path).lower(), size) in have:
            k = "already restored (same name+size)"
        elif not size:
            k = "empty file"
        else:
            ext = {}
            for row in old.execute("""SELECT foff, egen, type, bytenr, disk_nr, eoff, nr, ram, comp,
                                      itemsize - 21, leaf, itemoff, itemsize FROM extents
                                      WHERE owner=? AND ino=? ORDER BY gen""", (owner, ino)):
                ext[row[0]] = row                                  # newest leaf generation wins
            segs = file_segments([ext[f] for f in sorted(ext)])
            pieces, unreadable = plain_pieces(segs, size)
            covered = sum(b - a for a, b, _ in pieces)
            if unreadable or covered < size:
                k = "extent list incomplete"
            else:
                try:
                    head = read_range(fd, cmap, pieces, 0, min(16, size))
                    ok = header_ok(os.path.splitext(path)[1].decode(errors="replace").lstrip(".").lower(), head)
                except Exception:
                    ok = False
                k = "no known signature" if ok is None else ("intact header" if ok else "SUSPECT (header mismatch)")
                if not dry:
                    sub = b"_suspect/" if (ok is not None and not ok) else b""
                    out = os.path.join(os.fsencode(outdir), sub + os.fsencode(shares[owner]) + path)
                    if os.path.exists(out) and rec.execute("SELECT 1 FROM rec WHERE out=? AND NOT (owner=? AND ino=?)",
                                                           (out, owner, ino)).fetchone():
                        stem, e = os.path.splitext(out)
                        out = stem + b" (ino %d)" % ino + e          # same name twice: keep both
                    try:
                        md5 = write_pieces(fd, cmap, pieces, size, out)
                        t = otime or mtime
                        if t:
                            os.utime(out, (t, t))
                        rec.execute("INSERT OR REPLACE INTO rec VALUES (?,?,?,?,?,?,?)", (owner, ino, path, out, size, md5, k))
                    except Exception as ex:
                        k = f"error: {type(ex).__name__}"
            if (owner, path) in lost_names:
                stat[("lost tiny file found", k)] += 1
        stat[(shares[owner], k)] += 1; gb[(shares[owner], k)] += size or 0
        folder = (shares[owner], b"/".join(path.split(b"/")[:4]).decode(errors="replace"), k)
        stat_f[folder] += 1; gb_f[folder] += size or 0
    if not dry:
        rec.commit()
    for key in sorted(stat):
        print(f"  {key[0]:22} {key[1]:42} {stat[key]:>7} files {gb[key]/1e9:8.2f} GB")
    print("\nby folder (top 40 by size):")
    for key, _ in gb_f.most_common(40):
        print(f"  {gb_f[key]/1e9:8.2f} GB {stat_f[key]:>6}  {key[0]:12} {key[1][:60]:60} {key[2]}")


if __name__ == "__main__":
    main()
