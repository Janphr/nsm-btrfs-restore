#!/usr/bin/env python3
"""Cross-check Synology Drive repo copies against bytes readable independently on the volume.

  A) lost/incomplete files (table alt, source drive*): every byte method E CAN recover
     (e.g. everything after the encrypted first 4 KiB) must equal the Drive copy.
  B) fully restorable files (table alt_ok): the whole method-E result must equal the
     Drive pre-attack version -> two independent sources agree.

Usage: verify_drive.py <drive.sqlite> <share.sqlite> <chunk.txt> <device> [N]
  drive.sqlite = scan_tree.py + analyze.py DB of the @synologydrive subvolume
"""
import os, random, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btrfsmap import ChunkMap
from analyze import file_segments, plan
from extract import plain_pieces, read_piece
from drive_match import repo_path

EXT_COLS = "foff, gen, type, bytenr, disk_nr, eoff, nr, ram, comp, inline_size, leaf, itemoff, itemsize"

drive_db, share_db, chunk, dev = sys.argv[1:5]
n = int(sys.argv[5]) if len(sys.argv) > 5 else 300
cmap = ChunkMap(chunk)
fd = os.open(dev, os.O_RDONLY)
d = sqlite3.connect(drive_db)
s = sqlite3.connect(share_db)
ino_of = {bytes(p): i for i, p in d.execute(
    "SELECT ino, path FROM files WHERE cast(path as text) LIKE '/@sync/repo/%'")}
attack_gen = s.execute("SELECT min(i.transid) FROM files f JOIN inodes i ON i.ino=f.ino "
                       "WHERE f.status!='PLAIN'").fetchone()[0]


def drive_bytes(fid):
    ino = ino_of.get(repo_path(fid).encode())
    if ino is None:
        return None
    size = d.execute("SELECT size FROM inodes WHERE ino=?", (ino,)).fetchone()[0]
    exts = d.execute(f"SELECT {EXT_COLS} FROM extents WHERE ino=? ORDER BY foff", (ino,)).fetchall()
    pieces, unreadable = plain_pieces(file_segments(exts), size)
    if unreadable:
        return None
    buf = bytearray(size)
    for a, b, src in pieces:
        buf[a:b] = read_piece(fd, cmap, a, b, src)
    return bytes(buf)


def e_pieces(ino):
    osize, mode = s.execute("SELECT orig_size, mode FROM files WHERE ino=?", (ino,)).fetchone()
    exts = s.execute(f"SELECT {EXT_COLS} FROM extents WHERE ino=? ORDER BY foff", (ino,)).fetchall()
    pieces, missing = plan(file_segments(exts), osize, attack_gen, mode)
    return osize, pieces, missing


def compare(ino, fid):
    """Returns 'ok', 'DIFF', 'unverifiable' (no independent bytes) or 'absent'."""
    data = drive_bytes(fid)
    if data is None:
        return "absent", 0
    osize, pieces, _ = e_pieces(ino)
    if len(data) != osize:
        return "DIFF", 0
    checked = 0
    for a, b, src in pieces:
        if read_piece(fd, cmap, a, b, src) != data[a:b]:
            return "DIFF", checked
        checked += b - a
    return ("ok" if checked else "unverifiable"), checked


for label, sql in (("A lost files vs Drive", "SELECT a.ino, a.file_id FROM alt a JOIN files f ON f.ino=a.ino "
                    "WHERE a.file_id IS NOT NULL AND f.orig_size IS NOT NULL"),
                   ("B method E vs Drive", "SELECT ino, file_id FROM alt_ok WHERE size < 200000000")):
    try:
        rows = s.execute(sql).fetchall()
    except sqlite3.OperationalError:
        continue
    res, nbytes = {}, 0
    for ino, fid in random.sample(rows, min(n, len(rows))):
        r, c = compare(ino, fid)
        res[r] = res.get(r, 0) + 1
        nbytes += c
        if r == "DIFF":
            print(f"   DIFF ino {ino} file_id {fid}")
    print(f"{os.path.basename(share_db)} {label}: {res}  ({nbytes/1e6:.1f} MB compared)", flush=True)
