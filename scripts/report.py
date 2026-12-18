#!/usr/bin/env python3
"""Cross-share summary of the dry run. Usage: report.py /root/db/{259,257,...}.sqlite"""
import os, sqlite3, sys

PHOTO = {"jpg", "jpeg", "png", "heic", "heif", "cr2", "cr3", "nef", "arw", "dng", "gif", "tif", "tiff", "bmp", "webp", "raf", "orf", "rw2", "psd"}
VIDEO = {"mp4", "mov", "mkv", "avi", "m2ts", "mts", "3gp", "m4v", "wmv", "mpg", "mpeg", "vob", "divx", "webm", "lrv", "flv", "ts"}


def cat(ext):
    e = (ext or "").lower().lstrip(".")
    return "photo" if e in PHOTO else "video" if e in VIDEO else "other"


def bucket(n):
    for lim, name in ((4096, "<4K"), (8192, "4-8K"), (65536, "8-64K"), (1 << 20, "64K-1M"), (1 << 30, "1M-1G")):
        if n < lim:
            return name
    return ">1G"


tot = {}
sizes = {}
for db in sys.argv[1:]:
    share = os.path.basename(db).split(".")[0]
    con = sqlite3.connect(db)
    if not con.execute("SELECT name FROM sqlite_master WHERE name='files'").fetchone():
        continue
    for status, ext, osz, csz, path in con.execute("SELECT status, ext, orig_size, cur_size, path FROM files"):
        size = osz if osz is not None else csz
        thumb = b"/@eaDir/" in path
        c = "thumbnail" if thumb else cat(ext) if status != "PLAIN" else "plain"
        k = (status, c)
        n, b = tot.get(k, (0, 0))
        tot[k] = (n + 1, b + (size or 0))
        if status in ("E_MISSING", "INLINE") and not thumb:
            kb = (c, bucket(size or 0))
            n, b = sizes.get(kb, (0, 0))
            sizes[kb] = (n + 1, b + (size or 0))

print(f"{'status':12} {'category':10} {'files':>10} {'GB':>10}")
for (st, c), (n, b) in sorted(tot.items()):
    print(f"{st:12} {c:10} {n:>10} {b/1e9:>10.2f}")
print("\nnot fully recoverable (excluding @eaDir thumbnails), by size:")
for (c, bk), (n, b) in sorted(sizes.items()):
    print(f"  {c:6} {bk:7} {n:>9} files {b/1e9:>8.3f} GB")
