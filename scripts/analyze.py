#!/usr/bin/env python3
"""Dry run of method E for one subvolume. Reads only; writes results into the SQLite db.

Usage:
  analyze.py <db> <chunk-dump.txt> <device> [--attack-gen N]

For every regular file it records a row in table `files`:
  status  PLAIN        not encrypted (no .nsm/.hrr name) -> copy as is
          E_OK         every byte of the original is available (old extents / untouched data)
          E_MISSING    some bytes of the original are not available (missing_bytes > 0)
          INLINE       file data stored inline in metadata (tiny file) -> not recoverable by E
          FOOTER_BAD   .nsm/.hrr name but footer not recognised
  hdr_ok  1/0 = rebuilt header matches the original extension's signature, NULL = type unknown
"""
import argparse, os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btrfsmap import ChunkMap, LEAF_HEADER, INLINE_ITEM_HEADER, read_src, shift

ROOT_DIR = 256
ENC_SUFFIXES = (b".nsm", b".hrr")   # name endings the ransomware gives encrypted files
S_IFMT, S_IFREG = 0o170000, 0o100000

SIGS = {
    "jpg": [(0, b"\xff\xd8\xff")], "jpeg": [(0, b"\xff\xd8\xff")],
    "png": [(0, b"\x89PNG")], "gif": [(0, b"GIF8")], "bmp": [(0, b"BM")],
    "webp": [(0, b"RIFF")], "avi": [(0, b"RIFF")], "wav": [(0, b"RIFF")],
    "pdf": [(0, b"%PDF")],
    "zip": [(0, b"PK")], "docx": [(0, b"PK")], "xlsx": [(0, b"PK")], "pptx": [(0, b"PK")],
    "odt": [(0, b"PK")], "ods": [(0, b"PK")], "epub": [(0, b"PK")], "apk": [(0, b"PK")],
    "mkv": [(0, b"\x1aE\xdf\xa3")], "webm": [(0, b"\x1aE\xdf\xa3")],
    "tif": [(0, b"II*\x00"), (0, b"MM\x00*")], "tiff": [(0, b"II*\x00"), (0, b"MM\x00*")],
    "dng": [(0, b"II*\x00"), (0, b"MM\x00*")], "nef": [(0, b"II*\x00"), (0, b"MM\x00*")],
    "cr2": [(0, b"II*\x00")], "arw": [(0, b"II*\x00")], "orf": [(0, b"IIRO")], "rw2": [(0, b"IIU\x00")],
    "raf": [(0, b"FUJIFILM")], "psd": [(0, b"8BPS")],
    "mp3": [(0, b"ID3"), (0, b"\xff\xfb"), (0, b"\xff\xf3"), (0, b"\xff\xf2")],
    "flac": [(0, b"fLaC")], "ogg": [(0, b"OggS")],
    "wmv": [(0, b"\x30\x26\xb2\x75")], "asf": [(0, b"\x30\x26\xb2\x75")],
    "7z": [(0, b"7z\xbc\xaf")], "rar": [(0, b"Rar!")], "gz": [(0, b"\x1f\x8b")],
    "doc": [(0, b"\xd0\xcf\x11\xe0")], "xls": [(0, b"\xd0\xcf\x11\xe0")], "ppt": [(0, b"\xd0\xcf\x11\xe0")],
    "mts": [(4, b"G")], "m2ts": [(4, b"G")], "ts": [(0, b"G")],
    "exe": [(0, b"MZ")], "dll": [(0, b"MZ")], "iso": [],
}
QT_ATOMS = (b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot")
for e in ("mp4", "mov", "m4v", "m4a", "3gp", "heic", "heif", "avif", "cr3", "qt"):
    SIGS[e] = [(4, a) for a in QT_ATOMS]


def header_ok(ext, head):
    sigs = SIGS.get(ext.lower().lstrip("."))
    if not sigs:
        return None
    return int(any(head[o:o + len(s)] == s for o, s in sigs))


def parse_footer(buf, cur_size):
    """buf = last len(buf) bytes of the file. Returns dict or None."""
    # variant for originally EMPTY files (whole file = footer):
    #   "HARR" | 0x01 | nonce(24) | size(u32 BE, 0) | ext | ext_len | "HARR"   (38 + ext_len bytes)
    # variant for TINY files (whole file encrypted with an auth tag, content lost):
    #   "HARR" | 0x01 | nonce(24) | L (u32 BE) | ciphertext+tag(L) | u32 | ext | ext_len | "HARR"
    #   original size = L - 16                                            (42 + L + ext_len bytes)
    if len(buf) == cur_size and 38 <= cur_size < 300 and buf[:4] == b"HARR" and buf[-4:] == b"HARR" and buf[4] == 1:
        extlen = buf[-5]
        ext = buf[-5 - extlen:-5].decode("utf-8", "replace")
        L = int.from_bytes(buf[29:33], "big")
        if L == 0 and cur_size == 38 + extlen:
            return dict(osize=0, mode=1, ext=ext, flen=cur_size, f2="", nonce=buf[5:29].hex())
        if L >= 16 and cur_size == 42 + L + extlen:
            return dict(osize=L - 16, mode=1, ext=ext, flen=cur_size, f2="", nonce=buf[5:29].hex(),
                        tiny_encrypted=True)
    if len(buf) < 50 or buf[-4:] != b"HARR":   # 50 + len(ext): files without extension have 50
        return None
    f2 = buf[-12:-4]
    osize = int.from_bytes(buf[-20:-12], "big")
    nonce = buf[-44:-20]
    mode = buf[-45]
    if buf[-49:-45] != b"HARR":
        return None
    extlen = buf[-50]
    if extlen > len(buf) - 50:
        return None
    ext = buf[-50 - extlen:-50] if extlen else b""
    flen = 50 + extlen
    if osize + flen != cur_size:
        return None
    return dict(osize=osize, mode=mode, ext=ext.decode("utf-8", "replace"), flen=flen, f2=f2.hex(), nonce=nonce.hex())


class Reader:
    """Batches reads by physical address."""
    def __init__(self, dev, cmap):
        self.fd = os.open(dev, os.O_RDONLY)
        self.cmap = cmap

    def read_many(self, reqs):
        """reqs: list of (key, source, length). Plain addresses are read sorted by physical
        position; other sources (inline, compressed) one by one. Returns {key: bytes}."""
        out = {}
        phys = []
        for key, src, length in reqs:
            if isinstance(src, int):
                p, _ = self.cmap.to_physical(src, length)
                phys.append((p, length, key))
            else:
                try:
                    out[key] = read_src(self.fd, self.cmap, src, length)
                except Exception as ex:
                    print(f"    unreadable {key}: {ex}", file=sys.stderr)
        phys.sort()
        for i, (p, length, key) in enumerate(phys):
            out[key] = os.pread(self.fd, length, p)
            if i and i % 50000 == 0:
                print(f"    read {i}/{len(phys)}", file=sys.stderr, flush=True)
        return out


def file_segments(exts):
    """Current file layout: list of (start, end, ext_row) for regular extents (holes skipped)."""
    segs = []
    for row in exts:
        foff, gen, typ, bytenr, disk_nr, eoff, nr, ram, comp, inl = row[:10]
        if typ == 0:
            leaf, itemoff, itemsize = row[10:13] if len(row) >= 13 else (None, None, None)
            # inline: (kind, gen, leaf logical, itemoff, itemsize, compression)
            segs.append((foff, foff + (ram or inl or 0), ("inline", gen, leaf, itemoff, itemsize, comp)))
        elif bytenr:  # bytenr 0 = hole
            segs.append((foff, foff + nr, ("reg", gen, bytenr, eoff, ram, comp, disk_nr)))
    return segs


def src_at(seg, pos):
    """Data source (see btrfsmap) for file position pos inside segment seg."""
    start, _, info = seg
    if info[0] == "inline":
        _, _, leaf, itemoff, itemsize, comp = info
        if leaf is None:
            raise ValueError("inline data location unknown")
        dataoff = LEAF_HEADER + itemoff + INLINE_ITEM_HEADER
        if comp:
            return ("zleaf", leaf, dataoff, itemsize - INLINE_ITEM_HEADER, comp, pos - start)
        return ("leaf", leaf, dataoff + (pos - start))
    bytenr, eoff, comp, disk_nr = info[2], info[3], info[5], info[6]
    if comp:
        return ("z", bytenr, disk_nr, comp, eoff + (pos - start))
    return bytenr + eoff + (pos - start)


def logical_at(seg, pos):
    """Logical disk address of file position pos inside segment seg (regular, uncompressed)."""
    return src_at(seg, pos)


HEAD_LEN = 4096


def plan(segs, osize, attack_gen, mode):
    """Build a source plan for original bytes [0, osize).
    Returns (pieces, missing) where pieces = [(start, end, source)]."""
    old = {}
    for start, end, info in segs:
        if info[0] == "reg" and info[1] < attack_gen:
            bytenr, eoff, ram = info[2], info[3], info[4]
            base = start - eoff
            old[(bytenr, base)] = (base, base + ram, (start, end, info))
    old_ranges = sorted(old.values(), key=lambda x: x[:2])

    pieces, missing = [], 0
    for start, end, info in segs:
        a, b = max(start, 0), min(end, osize)
        if a >= b:
            continue
        if info[0] == "reg" and info[1] < attack_gen:
            pieces.append((a, b, src_at((start, end, info), a)))
            continue
        # new data (written by the attack): take the original from an old extent if one covers it
        pos = a
        while pos < b:
            src = next(((lo, hi, seg) for lo, hi, seg in old_ranges if lo <= pos < hi), None)
            if src is None:
                plain_ok = mode == 0x15 and info[0] == "reg"
                if plain_ok and pos < HEAD_LEN:
                    stop = min(b, HEAD_LEN)        # encrypted head with no old copy: lost
                    missing += stop - pos
                    pos = stop
                    continue
                if plain_ok:
                    # head-only mode: data after the first 4 KiB was written back unencrypted
                    pieces.append((pos, b, src_at((start, end, info), pos)))
                else:
                    missing += b - pos  # no old copy for the rest of this segment
                pos = b
                break
            lo, hi, seg = src
            stop = min(b, hi)
            # position pos in the ORIGINAL file maps to the old extent at (pos - lo)
            pieces.append((pos, stop, src_at(seg, pos)))
            pos = stop
    pieces.sort()
    # also count gaps (holes / ranges past the last extent)
    covered = sum(e - s for s, e, _ in pieces)
    gap = osize - covered - missing
    return pieces, missing + max(gap, 0)


def build_paths(con):
    refs = {ino: (parent, name) for ino, parent, name in con.execute("SELECT ino, parent, name FROM refs")}
    cache = {ROOT_DIR: b""}

    def path(ino, depth=0):
        if ino in cache:
            return cache[ino]
        if ino not in refs or depth > 200:
            return b"<orphan:%d>" % ino
        parent, name = refs[ino]
        p = path(parent, depth + 1) + b"/" + name
        cache[ino] = p
        return p
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("db"); ap.add_argument("chunkdump"); ap.add_argument("device")
    ap.add_argument("--attack-gen", type=int)
    ap.add_argument("--limit", type=int, help="only the first N encrypted files (test)")
    a = ap.parse_args()

    con = sqlite3.connect(a.db)
    cmap = ChunkMap(a.chunkdump)
    rd = Reader(a.device, cmap)
    path = build_paths(con)

    files = con.execute("""SELECT i.ino, i.size, i.mode, i.transid, i.mtime, i.otime, r.name
                           FROM inodes i JOIN refs r ON r.ino = i.ino""").fetchall()
    files = [f for f in files if (f[2] or 0) & S_IFMT == S_IFREG]
    enc = [f for f in files if f[6].lower().endswith(ENC_SUFFIXES)]
    if a.limit:
        enc = enc[:a.limit]
    attack_gen = a.attack_gen or min((f[3] for f in enc), default=1 << 62)
    print(f"{len(files)} regular files, {len(enc)} encrypted; attack generation >= {attack_gen}", file=sys.stderr)

    ext_rows = {}
    for row in con.execute("""SELECT ino, foff, gen, type, bytenr, disk_nr, eoff, nr, ram, comp, inline_size, leaf, itemoff, itemsize
                              FROM extents ORDER BY ino, foff"""):
        ext_rows.setdefault(row[0], []).append(row[1:])

    # pass 1: footers
    reqs, segs_of = [], {}
    results = {}
    for ino, size, mode, transid, mtime, otime, name in enc:
        segs = file_segments(ext_rows.get(ino, []))
        segs_of[ino] = segs
        want = min(size, 300)
        tail = [(s, e, i) for s, e, i in segs if e > size - want and s < size]
        if not tail:
            results[ino] = dict(status="FOOTER_BAD")
            continue
        for s, e, i in tail:
            lo, hi = max(s, size - want), min(e, size)
            reqs.append(((ino, lo), src_at((s, e, i), lo), hi - lo))
    print(f"  pass 1: reading {len(reqs)} footer pieces", file=sys.stderr, flush=True)
    got = rd.read_many(reqs)
    tails = {}
    for (ino, lo), data in sorted(got.items()):
        tails.setdefault(ino, []).append(data)

    # pass 2: plan + read the start of each rebuilt original
    reqs = []
    sizes = {f[0]: f[1] for f in enc}
    for ino, parts in tails.items():
        ft = parse_footer(b"".join(parts), sizes[ino])
        if not ft:
            results[ino] = dict(status="FOOTER_BAD")
            continue
        if ft.get("tiny_encrypted") or any(sg[2][0] == "inline" for sg in segs_of[ino]):
            # tiny file stored inline: fully encrypted, original data gone (footer still tells size/ext)
            results[ino] = dict(ft, status="E_OK" if ft["osize"] == 0 else "INLINE",
                                missing=ft["osize"], pieces=0)
            continue
        pieces, missing = plan(segs_of[ino], ft["osize"], attack_gen, ft["mode"])
        r = dict(ft, missing=missing, status="E_OK" if missing == 0 else "E_MISSING", pieces=len(pieces))
        results[ino] = r
        if pieces and pieces[0][0] == 0:
            n = min(16, pieces[0][1])
            reqs.append(((ino, 0), pieces[0][2], n))
    print(f"  pass 2: reading {len(reqs)} rebuilt headers", file=sys.stderr, flush=True)
    heads = rd.read_many(reqs)
    for (ino, _), data in heads.items():
        results[ino]["hdr_ok"] = header_ok(results[ino]["ext"], data)
        results[ino]["head"] = data[:8].hex()

    con.executescript("""DROP TABLE IF EXISTS files;
      CREATE TABLE files(ino INTEGER PRIMARY KEY, path BLOB, orig_path BLOB, cur_size INT, orig_size INT,
        ext TEXT, mode INT, status TEXT, missing INT, pieces INT, hdr_ok INT, head TEXT, mtime INT, otime INT);""")
    rows = []
    for ino, size, mode, transid, mtime, otime, name in files:
        p = path(ino)
        r = results.get(ino)
        if r is None and name.lower().endswith(ENC_SUFFIXES):
            continue  # not analysed (--limit)
        if r is None:
            rows.append((ino, p, p, size, size, None, None, "PLAIN", 0, None, None, None, mtime, otime))
            continue
        orig = p[:-4] + r["ext"].encode() if "ext" in r else None
        rows.append((ino, p, orig, size, r.get("osize"), r.get("ext"), r.get("mode"), r["status"],
                     r.get("missing"), r.get("pieces"), r.get("hdr_ok"), r.get("head"), mtime, otime))
    con.executemany("INSERT INTO files VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    con.commit()

    q = lambda sql: con.execute(sql).fetchall()
    print("\nstatus           files        GB")
    for st, n, gb in q("SELECT status, count(*), round(sum(coalesce(orig_size,cur_size))/1e9,2) FROM files GROUP BY status ORDER BY 2 DESC"):
        print(f"  {st:12} {n:>10} {gb:>10}")
    print("\nencrypted by type (top 25): ext, files, GB, E_OK, header ok, header bad")
    for row in q("""SELECT lower(ext), count(*), round(sum(orig_size)/1e9,2), sum(status='E_OK'),
                    sum(hdr_ok=1), sum(hdr_ok=0) FROM files WHERE ext IS NOT NULL
                    GROUP BY lower(ext) ORDER BY 3 DESC LIMIT 25"""):
        print("  ", row)
    print("\nmodes:", q("SELECT mode, count(*) FROM files WHERE mode IS NOT NULL GROUP BY mode"))
    dup = q("SELECT count(*) FROM (SELECT orig_path FROM files WHERE orig_path IS NOT NULL GROUP BY orig_path HAVING count(*) > 1)")
    print("restored-name collisions:", dup[0][0])


if __name__ == "__main__":
    main()
