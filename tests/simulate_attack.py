#!/usr/bin/env python3
"""Imitate what NSM/HRR does to a file, on a TEST filesystem only.

Usage: simulate_attack.py FILE[:regions] ...

  default   mode 0x15: overwrite the first 4096 bytes in place with random bytes
  :regions  mode 0x17: overwrite 4 regions (up to 256 KiB each) at 0/25/50/75 %

Then a footer is appended and the file is renamed from name.ext to name.nsm, exactly as
observed on attacked NAS volumes:
  ext | ext_len | "HARR" | mode | nonce(24) | orig_size (u64 BE) | 8 bytes | "HARR"
On Btrfs (copy-on-write) the overwritten ranges get NEW extents while the old ones stay
allocated because the rest of the file still points into them - that is what
nsm-btrfs-restore relies on.
"""
import os, sys

HEAD = 4096
REGION = 256 << 10


def attack(path, regions):
    size = os.path.getsize(path)
    fd = os.open(path, os.O_RDWR)
    try:
        if regions:
            for frac in (0, 0.25, 0.5, 0.75):
                off = int(size * frac) // 4096 * 4096
                n = min(REGION, size - off)
                os.pwrite(fd, os.urandom(n), off)
            mode = 0x17
        else:
            os.pwrite(fd, os.urandom(min(HEAD, size)), 0)
            mode = 0x15
        stem, ext = os.path.splitext(path)
        e = ext.encode()
        footer = (e + bytes([len(e)]) + b"HARR" + bytes([mode]) + os.urandom(24)
                  + size.to_bytes(8, "big") + (HEAD).to_bytes(4, "big") + b"\0" * 4 + b"HARR")
        os.pwrite(fd, footer, size)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(path, stem + ".nsm")


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        p, _, opt = arg.partition(":")
        attack(p, opt == "regions")
