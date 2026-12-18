#!/usr/bin/env python3
"""Verify a finished restore on the destination drive.

  1. every file in the manifest exists with the expected size
  2. N random files are read back and their md5 compared with the md5 computed while writing
  3. random photos/videos/PDFs/archives are decoded (verify_decode.check)

Usage: verify_dest.py <dest> [N_md5=3000]
"""
import hashlib, os, random, sqlite3, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_decode import check, GROUPS, SAMPLE

dest = sys.argv[1]
n_md5 = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
man = sqlite3.connect(os.path.join(dest, "_restore", "manifest.sqlite"))
rows = man.execute("SELECT share, ino, out, size, md5, source, place FROM done").fetchall()

bad = collections.Counter()
for share, ino, out, size, md5, source, place in rows:
    try:
        if os.path.getsize(bytes(out)) != size:
            bad["wrong size"] += 1; print("SIZE", bytes(out), flush=True)
    except FileNotFoundError:
        bad["missing"] += 1; print("MISSING", bytes(out), flush=True)
print(f"1) {len(rows)} files in manifest; problems: {dict(bad) or 'none'}", flush=True)

random.seed(1)
sample = random.sample([r for r in rows if r[3] < (2 << 30)], min(n_md5, len(rows)))
res, nbytes = collections.Counter(), 0
for share, ino, out, size, md5, source, place in sample:
    h = hashlib.md5()
    with open(bytes(out), "rb") as f:
        for blk in iter(lambda: f.read(8 << 20), b""):
            h.update(blk)
    ok = h.hexdigest() == md5
    res["md5 ok" if ok else "MD5 DIFF"] += 1
    nbytes += size
    if not ok:
        print("MD5 DIFF", bytes(out), flush=True)
print(f"2) read-back md5: {dict(res)} ({nbytes/1e9:.1f} GB re-read)", flush=True)

normal = [r for r in rows if r[6] == "normal"]
by_ext = collections.defaultdict(list)
for r in normal:
    by_ext[bytes(r[2]).rsplit(b".", 1)[-1].decode("utf-8", "replace").lower()].append(r)
for group, exts in GROUPS.items():
    pool = [r for e in exts for r in by_ext.get(e, [])]
    res = collections.Counter()
    for share, ino, out, size, md5, source, place in random.sample(pool, min(int(SAMPLE[group]), len(pool))):
        p = bytes(out).decode("utf-8", "surrogateescape")
        r = check(p, p.rsplit(".", 1)[-1].lower(), size)
        st = r[0] if isinstance(r, tuple) else r
        res[st] += 1
        if st != "ok":
            print(f"   {group} {st}: {p} {r[1][:120] if isinstance(r, tuple) else ''}", flush=True)
    print(f"3) decode {group}: {dict(res)}", flush=True)
