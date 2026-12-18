#!/usr/bin/env python3
"""Logical -> physical address mapping for a single-device Btrfs,
built from `btrfs inspect-internal dump-tree -t chunk <dev>` output.

Usage as a tool:
  btrfsmap.py <chunk-dump.txt> <device> <logical> <length> <outfile>
copies <length> bytes starting at Btrfs logical address <logical> into <outfile>.
Opens <device> read-only.
"""
import bisect, re, sys


class ChunkMap:
    def __init__(self, dump_path):
        text = open(dump_path, encoding="utf-8", errors="replace").read()
        chunks = []
        for m in re.finditer(
            r"key \(FIRST_CHUNK_TREE CHUNK_ITEM (\d+)\).*?length (\d+) .*?type (\S+).*?stripe 0 devid (\d+) offset (\d+)",
            text, re.S):
            start, length, ctype, devid, off = m.groups()
            chunks.append((int(start), int(length), ctype, int(devid), int(off)))
        chunks.sort()
        self.chunks = chunks
        self.starts = [c[0] for c in chunks]
        devids = {c[3] for c in chunks}
        if devids != {1}:
            raise SystemExit(f"multi-device filesystem not supported: {devids}")

    def to_physical(self, logical, length=1):
        i = bisect.bisect_right(self.starts, logical) - 1
        if i < 0:
            raise ValueError(f"logical {logical} before first chunk")
        start, clen, ctype, _, off = self.chunks[i]
        if logical + length > start + clen:
            raise ValueError(f"range {logical}+{length} crosses chunk end ({ctype})")
        if "RAID" in ctype:
            raise ValueError(f"striped chunk type {ctype} not supported")
        return off + (logical - start), ctype


def read_logical(dev_fd, cmap, logical, length):
    import os
    phys, _ = cmap.to_physical(logical, length)
    return os.pread(dev_fd, length, phys)


# --- data sources ------------------------------------------------------------------------
# A "source" says where file bytes come from. The LAST element is always the byte offset,
# so shift() works for every kind:
#   int                                   uncompressed data at this logical address
#   ("leaf", leaf, off)                   inline data, byte `off` inside metadata leaf `leaf`
#   ("z", bytenr, disk_nr, comp, off)     compressed regular extent; `off` into the decompressed data
#   ("zleaf", leaf, dataoff, datalen, comp, off)  compressed inline data
NODESIZE = 16384
LEAF_HEADER = 101          # struct btrfs_header
INLINE_ITEM_HEADER = 21    # generation, ram_bytes, compression, encryption, other_encoding, type
_zcache = {}


def shift(src, d):
    return src + d if isinstance(src, int) else src[:-1] + (src[-1] + d,)


def _decompress(comp, data):
    if comp == 3:
        import zstandard
        return zstandard.ZstdDecompressor().decompressobj().decompress(data)
    if comp == 1:
        import zlib
        return zlib.decompressobj().decompress(data)
    raise ValueError(f"compression type {comp} (lzo) not supported")


def read_src(fd, cmap, src, length):
    import os
    if isinstance(src, int):
        phys, _ = cmap.to_physical(src, length)
        return os.pread(fd, length, phys)
    kind = src[0]
    if kind == "leaf":
        _, leaf, off = src
        phys, _ = cmap.to_physical(leaf, NODESIZE)
        return os.pread(fd, NODESIZE, phys)[off:off + length]
    if kind in ("z", "zleaf"):
        key = src[:-1]
        if key not in _zcache:
            if kind == "z":
                _, bytenr, disk_nr, comp, _ = src
                phys, _ = cmap.to_physical(bytenr, disk_nr)
                raw = os.pread(fd, disk_nr, phys)
            else:
                _, leaf, dataoff, datalen, comp, _ = src
                phys, _ = cmap.to_physical(leaf, NODESIZE)
                raw = os.pread(fd, NODESIZE, phys)[dataoff:dataoff + datalen]
            if len(_zcache) > 256:
                _zcache.clear()
            _zcache[key] = _decompress(comp, raw)
        off = src[-1]
        out = _zcache[key][off:off + length]
        if len(out) != length:
            raise ValueError(f"decompressed extent too short at {src}")
        return out
    raise ValueError(f"unknown source {src!r}")


if __name__ == "__main__":
    import os
    dump, dev, logical, length, out = sys.argv[1:6]
    cmap = ChunkMap(dump)
    fd = os.open(dev, os.O_RDONLY)
    data = read_logical(fd, cmap, int(logical), int(length))
    with open(out, "wb") as f:
        f.write(data)
    phys, ctype = cmap.to_physical(int(logical), int(length))
    print(f"{len(cmap.chunks)} chunks; logical {logical} -> physical {phys} ({ctype}); wrote {len(data)} bytes to {out}")
