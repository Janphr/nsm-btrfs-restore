#!/usr/bin/env python3
"""Parse `btrfs inspect-internal dump-tree -t root` output: list subvolumes
with id, parent, name, generation, otime and root flags."""
import re, sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
items = re.split(r"\n\s*item \d+ ", text)

refs, roots = {}, {}
for it in items:
    m = re.match(r"key \((\S+) ROOT_REF (\d+)\)", it)
    if m:
        parent = 5 if m.group(1) == "FS_TREE" else int(m.group(1))
        name = re.search(r"name:? (.*)", it)
        refs[int(m.group(2))] = (parent, name.group(1).strip() if name else "?")
        continue
    m = re.match(r"key \((\S+) ROOT_ITEM (\d+)\)", it)
    if m:
        try:
            rid = int(m.group(1))
        except ValueError:
            continue
        g = re.search(r"generation (\d+)", it)
        f = re.search(r"flags (0x[0-9a-f]+)", it)
        ot = re.search(r"otime \S+ \((\S+ \S+)\)", it) or re.search(r"otime (\S+)", it)
        roots[rid] = (int(g.group(1)) if g else 0, f.group(1) if f else "", ot.group(1) if ot else "")

for rid in sorted(set(refs) | {r for r in roots if r >= 256}):
    parent, name = refs.get(rid, (None, "<no ref: deleted/orphan>"))
    gen, flags, otime = roots.get(rid, (0, "", ""))
    print(f"{rid:5} parent={parent} gen={gen:<8} flags={flags:<14} otime={otime:<20} {name}")
