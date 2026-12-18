#!/usr/bin/env python3
"""Stream `btrfs inspect-internal dump-tree -t <subvol> <dev>` (stdin) into SQLite.

Usage:
  btrfs inspect-internal dump-tree -t 259 /dev/mapper/vg1-volume_1 \
    | python3 -I scan_tree.py /root/db/259.sqlite

Tables:
  inodes(ino, size, nbytes, mode, nlink, flags, transid, gen, mtime, ctime, otime)
  refs(ino, parent, name)          -- first INODE_REF of each inode; name as exact bytes (BLOB)
  extents(ino, foff, gen, type, bytenr, disk_nr, eoff, nr, ram, comp, inline_size)
"""
import re, sqlite3, sys

DB = sys.argv[1]

RE_ITEM = re.compile(r"^\titem \d+ key \((\S+) (\S+) (\S+)\) itemoff (\d+) itemsize (\d+)")
RE_LEAF = re.compile(r"^leaf (\d+) items")
RE_GEN = re.compile(r"generation (\d+) transid (\d+) size (\d+) nbytes (\d+)")
RE_MODE = re.compile(r"mode (\d+) links (\d+)")
RE_FLAGS = re.compile(r"flags (0x[0-9a-f]+)")
RE_TIME = re.compile(r"^\t\t(atime|ctime|mtime|otime) (\d+)\.(\d+)")
RE_REFNAME = re.compile(r"index \d+ namelen (\d+) name: (.*)$")
RE_EGEN = re.compile(r"generation (\d+) type (\d+)")
RE_DISK = re.compile(r"extent data disk byte (\d+) nr (\d+)")
RE_OFF = re.compile(r"extent data offset (\d+) nr (\d+) ram (\d+)")
RE_COMP = re.compile(r"extent compression (\d+)")
RE_INLINE = re.compile(r"inline extent data size (\d+) ram_bytes (\d+) compression (\d+)")
RE_OCT = re.compile(rb"\\([0-7]{3})|\\(.)", re.S)


def unescape(s: str) -> bytes:
    raw = s.encode("utf-8", "surrogateescape")
    return RE_OCT.sub(lambda m: bytes([int(m.group(1), 8)]) if m.group(1) else m.group(2), raw)


def main():
    con = sqlite3.connect(DB)
    con.executescript("""
    PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
    DROP TABLE IF EXISTS inodes; DROP TABLE IF EXISTS refs; DROP TABLE IF EXISTS extents;
    CREATE TABLE inodes(ino INTEGER PRIMARY KEY, size INT, nbytes INT, mode INT, nlink INT, flags INT,
                        transid INT, gen INT, mtime INT, ctime INT, otime INT);
    CREATE TABLE refs(ino INTEGER PRIMARY KEY, parent INT, name BLOB);
    CREATE TABLE extents(ino INT, foff INT, gen INT, type INT, bytenr INT, disk_nr INT, eoff INT,
                         nr INT, ram INT, comp INT, inline_size INT, leaf INT, itemoff INT, itemsize INT);
    """)
    inodes, refs, extents = [], [], []
    bad_names = 0

    def flush():
        con.executemany("INSERT OR REPLACE INTO inodes VALUES (?,?,?,?,?,?,?,?,?,?,?)", inodes)
        con.executemany("INSERT OR IGNORE INTO refs VALUES (?,?,?)", refs)
        con.executemany("INSERT INTO extents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", extents)
        inodes.clear(); refs.clear(); extents.clear()

    cur = None   # (kind, obj, off, dict)
    leaf = None  # logical address of the leaf currently being printed

    def finish():
        nonlocal cur, bad_names
        if not cur:
            return
        kind, obj, off, d = cur
        if kind == "INODE_ITEM" and "size" in d:
            inodes.append((obj, d["size"], d["nbytes"], d.get("mode"), d.get("nlink"), d.get("flags"),
                           d["transid"], d["gen"], d.get("mtime"), d.get("ctime"), d.get("otime")))
        elif kind == "INODE_REF" and "name" in d:
            if len(d["name"]) != d["namelen"]:
                bad_names += 1
            refs.append((obj, off, d["name"]))
        elif kind == "EXTENT_DATA" and "type" in d:
            extents.append((obj, off, d["gen"], d["type"], d.get("bytenr"), d.get("disk_nr"), d.get("eoff"),
                            d.get("nr"), d.get("ram"), d.get("comp", 0), d.get("inline_size"),
                            d["leaf"], d["itemoff"], d["itemsize"]))
        cur = None
        if len(extents) + len(inodes) > 200000:
            flush()

    for line in sys.stdin:
        m = RE_ITEM.match(line)
        if m:
            finish()
            obj, kind, off, itemoff, itemsize = m.groups()
            if kind in ("INODE_ITEM", "INODE_REF", "EXTENT_DATA") and obj.isdigit():
                cur = (kind, int(obj), int(off) if off.isdigit() else 0,
                       {"leaf": leaf, "itemoff": int(itemoff), "itemsize": int(itemsize)})
            continue
        if line.startswith("leaf ") or line.startswith("node "):
            # headers: "leaf N items ..." then "leaf N flags ..."; only the first sets the location
            finish()
            m = RE_LEAF.match(line)
            if m:
                leaf = int(m.group(1))
            elif line.startswith("node ") and " level " in line:
                leaf = None
            continue
        if not cur:
            continue
        kind, _, _, d = cur
        if kind == "INODE_ITEM":
            if (m := RE_GEN.search(line)):
                d["gen"], d["transid"], d["size"], d["nbytes"] = map(int, m.groups())
            elif (m := RE_MODE.search(line)):
                d["mode"], d["nlink"] = int(m.group(1), 8), int(m.group(2))
            elif "sequence" in line and (m := RE_FLAGS.search(line)):
                d["flags"] = int(m.group(1), 16)
            elif (m := RE_TIME.match(line)):
                d[m.group(1)] = int(m.group(2))
        elif kind == "INODE_REF":
            if "name" not in d and (m := RE_REFNAME.search(line.rstrip("\n"))):
                d["namelen"], d["name"] = int(m.group(1)), unescape(m.group(2))
        elif kind == "EXTENT_DATA":
            if (m := RE_EGEN.search(line)):
                d["gen"], d["type"] = map(int, m.groups())
            elif (m := RE_DISK.search(line)):
                d["bytenr"], d["disk_nr"] = map(int, m.groups())
            elif (m := RE_OFF.search(line)):
                d["eoff"], d["nr"], d["ram"] = map(int, m.groups())
            elif (m := RE_COMP.search(line)):
                d["comp"] = int(m.group(1))
            elif (m := RE_INLINE.search(line)):
                d["inline_size"], d["ram"], d["comp"] = map(int, m.groups())
    finish()
    flush()
    con.execute("CREATE INDEX ext_ino ON extents(ino, foff)")
    con.execute("CREATE INDEX ref_parent ON refs(parent)")
    con.commit()
    n_in = con.execute("SELECT count(*) FROM inodes").fetchone()[0]
    n_ex = con.execute("SELECT count(*) FROM extents").fetchone()[0]
    print(f"{DB}: {n_in} inodes, {n_ex} extents, name length mismatches: {bad_names}", file=sys.stderr)


if __name__ == "__main__":
    main()
