#!/usr/bin/env python3
"""Find DELETED files in old (unreferenced, not yet overwritten) Btrfs metadata leaves.

Btrfs never overwrites metadata in place: every change writes new tree blocks, and the old
ones stay on disk until their space is reused. This scans every METADATA chunk of the volume
for leaf nodes of the given subvolumes and records all items of inodes that no longer exist
in the current tree (deleted files and folders, e.g. what the ransomware removed).

Usage:
  scan_old.py <chunk.txt> <device> <out.sqlite> OWNER[=current.sqlite] ...
    OWNER          subvolume id (tree owner), e.g. 306
    current.sqlite DB from scan_tree.py for that subvolume (table inodes); inodes present
                   there are skipped. Without it, every inode found is recorded.

Output tables (one row per item version; `gen` = generation of the leaf it was found in):
  leaves(logical, owner, gen)
  inodes(owner, ino, gen, transid, size, nbytes, mode, nlink, mtime, otime)
  refs(owner, ino, parent, name, gen)
  extents(owner, ino, foff, gen, egen, type, bytenr, disk_nr, eoff, nr, ram, comp, leaf, itemoff, itemsize)
Read-only on the device.
"""
import os, sqlite3, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btrfsmap import ChunkMap, NODESIZE, LEAF_HEADER

INODE_ITEM, INODE_REF, EXTENT_DATA = 1, 12, 108
READ = 64 << 20
H = struct.Struct("<32s16sQQ16sQQIB")        # csum fsid bytenr flags chunk_uuid generation owner nritems level
ITEM = struct.Struct("<QBQII")                 # objectid type offset data_offset data_size


def main():
    chunk, dev, out, *specs = sys.argv[1:]
    cmap = ChunkMap(chunk)
    fd = os.open(dev, os.O_RDONLY)
    owners, current = set(), {}
    for s in specs:
        o, _, db = s.partition("=")
        o = int(o); owners.add(o)
        current[o] = {r[0] for r in sqlite3.connect(f"file:{db}?mode=ro", uri=True).execute("SELECT ino FROM inodes")} if db else set()
    con = sqlite3.connect(out)
    con.executescript("""
      DROP TABLE IF EXISTS leaves; DROP TABLE IF EXISTS inodes; DROP TABLE IF EXISTS refs; DROP TABLE IF EXISTS extents;
      CREATE TABLE leaves(logical INTEGER PRIMARY KEY, owner INT, gen INT);
      CREATE TABLE inodes(owner INT, ino INT, gen INT, transid INT, size INT, nbytes INT, mode INT, nlink INT,
                          mtime INT, otime INT, UNIQUE(owner, ino, gen));
      CREATE TABLE refs(owner INT, ino INT, parent INT, name BLOB, gen INT, UNIQUE(owner, ino, parent, name, gen));
      CREATE TABLE extents(owner INT, ino INT, foff INT, gen INT, egen INT, type INT, bytenr INT, disk_nr INT,
                           eoff INT, nr INT, ram INT, comp INT, leaf INT, itemoff INT, itemsize INT,
                           UNIQUE(owner, ino, foff, gen));""")

    meta = [c for c in cmap.chunks if "METADATA" in c[2]]
    total = sum(c[1] for c in meta)
    print(f"{len(meta)} metadata chunks, {total/1e9:.1f} GB to scan; owners {sorted(owners)}", file=sys.stderr, flush=True)
    fsid, done, nleaf, t0, last = None, 0, 0, time.time(), 0
    for start, length, ctype, _, phys in meta:
        for off in range(0, length, READ):
            buf = os.pread(fd, min(READ, length - off), phys + off)
            for n in range(0, len(buf) - NODESIZE + 1, NODESIZE):
                node = buf[n:n + NODESIZE]
                _, fs, bytenr, _, _, gen, owner, nritems, level = H.unpack_from(node)
                logical = start + off + n
                if bytenr != logical or level != 0:
                    continue
                if fsid is None:
                    fsid = fs
                if fs != fsid or owner not in owners or not 0 < nritems < 1000:
                    continue
                cur = current[owner]
                rows_i, rows_r, rows_e, hit = [], [], [], False
                for k in range(nritems):
                    oid, typ, koff, doff, dsize = ITEM.unpack_from(node, LEAF_HEADER + k * ITEM.size)
                    if oid in cur or typ not in (INODE_ITEM, INODE_REF, EXTENT_DATA):
                        continue
                    d = LEAF_HEADER + doff
                    if d + dsize > NODESIZE:
                        break                           # corrupt / partially overwritten leaf
                    hit = True
                    if typ == INODE_ITEM and dsize >= 160:
                        g, tid, size, nbytes = struct.unpack_from("<QQQQ", node, d)
                        nlink, _, _, mode = struct.unpack_from("<IIII", node, d + 40)
                        mtime = struct.unpack_from("<Q", node, d + 136)[0]
                        otime = struct.unpack_from("<Q", node, d + 148)[0]
                        rows_i.append((owner, oid, gen, tid, size, nbytes, mode, nlink, mtime, otime))
                    elif typ == INODE_REF:
                        p = d
                        while p + 10 <= d + dsize:
                            _, nlen = struct.unpack_from("<QH", node, p)
                            rows_r.append((owner, oid, koff, node[p + 10:p + 10 + nlen], gen))
                            p += 10 + nlen
                    elif typ == EXTENT_DATA and dsize >= 21:
                        egen, ram, comp, _, _, etype = struct.unpack_from("<QQBBHB", node, d)
                        if etype == 0:                  # inline: data stays in this leaf
                            rows_e.append((owner, oid, koff, gen, egen, 0, None, None, None, None, ram, comp,
                                           logical, doff, dsize))
                        elif dsize >= 53:
                            bnr, dnr, eoff, nr = struct.unpack_from("<QQQQ", node, d + 21)
                            rows_e.append((owner, oid, koff, gen, egen, etype, bnr, dnr, eoff, nr, ram, comp,
                                           logical, doff, dsize))
                if hit:
                    nleaf += 1
                    con.execute("INSERT OR IGNORE INTO leaves VALUES (?,?,?)", (logical, owner, gen))
                    con.executemany("INSERT OR IGNORE INTO inodes VALUES (?,?,?,?,?,?,?,?,?,?)", rows_i)
                    con.executemany("INSERT OR IGNORE INTO refs VALUES (?,?,?,?,?)", rows_r)
                    con.executemany("INSERT OR IGNORE INTO extents VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows_e)
            done += len(buf)
            if time.time() - last > 30:
                last = time.time(); con.commit()
                print(f"  {done/1e9:.1f}/{total/1e9:.1f} GB, {nleaf} leaves with deleted items, "
                      f"{done/1e6/(last-t0):.0f} MB/s", file=sys.stderr, flush=True)
    con.execute("CREATE INDEX IF NOT EXISTS refs_parent ON refs(owner, parent)")
    con.execute("CREATE INDEX IF NOT EXISTS ext_ino ON extents(owner, ino, foff)")
    con.commit()
    for t in ("leaves", "inodes", "refs", "extents"):
        print(t, con.execute(f"SELECT count(*) FROM {t}").fetchone()[0], file=sys.stderr)


if __name__ == "__main__":
    main()
