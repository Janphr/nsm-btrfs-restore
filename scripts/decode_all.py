#!/usr/bin/env python3
"""Decode-test every photo/video/PDF/archive under a folder (verify_decode.check).
Usage: decode_all.py <dir> > result.tsv     (columns: status, ext, size, path, detail)"""
import os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_decode import check, GROUPS
known = set().union(*GROUPS.values())
res = collections.Counter()
for dp, dns, fns in os.walk(sys.argv[1]):
    for f in sorted(fns):
        ext = f.rsplit(".", 1)[-1].lower() if "." in f else ""
        if ext not in known:
            continue
        p = os.path.join(dp, f); size = os.path.getsize(p)
        r = check(p, ext, size)
        st, detail = (r if isinstance(r, tuple) else (r, ""))
        res[(st, ext)] += 1
        print(f"{st}\t{ext}\t{size}\t{p}\t{str(detail)[:200].replace(chr(10), ' ')}", flush=True)
for k, v in sorted(res.items()):
    print(f"# {k[0]} {k[1]} {v}", file=sys.stderr)
