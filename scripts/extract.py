#!/usr/bin/env python3
"""Rebuild selected files from the (read-only) NAS volume into an output folder.

Usage:
  extract.py <db> <chunk-dump.txt> <device> <outdir> [--attack-gen N] PATTERN...

PATTERN is an fnmatch glob on the ORIGINAL path inside the share (e.g. '/@sync/*.sqlite*'
or '*/Uni/*.pdf'). Unencrypted files are copied as they are; .nsm files are rebuilt with
method E under their original name. Bytes that are not available are filled with zeros and
the file is listed in <outdir>/_incomplete.txt. Needs `analyze.py` to have run on <db>.
"""
import argparse, fnmatch, os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btrfsmap import ChunkMap, read_src, shift
from analyze import file_segments, src_at, plan

CHUNK = 8 << 20


def plain_pieces(segs, size):
    """Pieces for a file whose CURRENT content is wanted (unencrypted files, Drive copies).
    Returns (pieces, unreadable) where unreadable=True if some data location is unknown."""
    pieces, unreadable = [], False
    for start, end, info in segs:
        a, b = start, min(end, size)
        if a >= b:
            continue
        try:
            pieces.append((a, b, src_at((start, end, info), a)))
        except ValueError:
            unreadable = True
    return pieces, unreadable


def read_piece(fd, cmap, a, b, src):
    """Bytes [a, b) of a file whose piece starts at a with source src."""
    return read_src(fd, cmap, src, b - a)


def write_file(fd, cmap, pieces, size, out):
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "wb") as f:
        f.truncate(size)  # unavailable ranges / holes stay zero
        for a, b, src in pieces:
            pos = a
            while pos < b:
                n = min(CHUNK, b - pos)
                f.seek(pos)
                f.write(read_src(fd, cmap, shift(src, pos - a), n))
                pos += n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("db"); ap.add_argument("chunkdump"); ap.add_argument("device"); ap.add_argument("outdir")
    ap.add_argument("patterns", nargs="+")
    ap.add_argument("--attack-gen", type=int)
    a = ap.parse_args()

    con = sqlite3.connect(a.db)
    cmap = ChunkMap(a.chunkdump)
    fd = os.open(a.device, os.O_RDONLY)
    attack_gen = a.attack_gen or con.execute(
        "SELECT min(i.transid) FROM files f JOIN inodes i ON i.ino=f.ino WHERE f.status != 'PLAIN'").fetchone()[0] or (1 << 62)

    rows = con.execute("SELECT ino, orig_path, cur_size, orig_size, mode, status FROM files").fetchall()
    todo = [r for r in rows if r[1] and any(fnmatch.fnmatch(r[1].decode("utf-8", "surrogateescape"), p) for p in a.patterns)]
    print(f"{len(todo)} files match", file=sys.stderr)
    incomplete = []
    for n, (ino, opath, csize, osize, mode, status) in enumerate(todo, 1):
        exts = con.execute("""SELECT foff, gen, type, bytenr, disk_nr, eoff, nr, ram, comp, inline_size, leaf, itemoff, itemsize
                              FROM extents WHERE ino=? ORDER BY foff""", (ino,)).fetchall()
        segs = file_segments(exts)
        rel = opath.decode("utf-8", "surrogateescape").lstrip("/")
        out = os.path.join(a.outdir, rel)
        if status == "PLAIN":
            pieces, inline = plain_pieces(segs, csize)
            size, missing = csize, (csize if inline else 0)
        elif status in ("E_OK", "E_MISSING"):
            pieces, missing = plan(segs, osize, attack_gen, mode)
            size = osize
        else:
            incomplete.append(f"{status}\t{rel}")
            continue
        write_file(fd, cmap, pieces, size, out)
        if missing:
            incomplete.append(f"{status}\tmissing={missing}\t{rel}")
        if n % 1000 == 0:
            print(f"  {n}/{len(todo)}", file=sys.stderr, flush=True)
    if incomplete:
        with open(os.path.join(a.outdir, "_incomplete.txt"), "a", encoding="utf-8") as f:
            f.write("\n".join(incomplete) + "\n")
    print(f"done: {len(todo)} files, {len(incomplete)} incomplete/skipped", file=sys.stderr)


if __name__ == "__main__":
    main()
