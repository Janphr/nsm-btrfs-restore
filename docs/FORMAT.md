# What NSM / HRR does to a file, and why Btrfs keeps the original

Everything here was observed on a real attacked Synology volume, then checked against
pre-attack copies of the same files. Post numbers [#nn] refer to the BleepingComputer
support thread on this ransomware.

## Encrypted files

- `name.ext` becomes `name.nsm`. The original extension is **replaced**, not appended,
  and stored in the footer. A sibling variant uses `.hrr`.
- Ransom notes: `READ_ME_UNLOCK_FILES.txt`, `README_FOR_DECRYPT.txt`, `README_FOR_RECOVERY.txt`
  (and an HTML variant).
- Cipher: XChaCha20. The key comes from the attacker's server, so there is no decryptor.
- Two modes, told apart by a mode byte in the footer:

| mode | what is encrypted |
|---|---|
| `0x15` | only the **first 4096 bytes** (most files) |
| `0x17` | 4 regions of up to 256 KiB at about 0 / 25 / 50 / 75 % of the file (seen mostly on PDFs) [#56] |

Everything else in the file is left as it was.

## Footer

Appended to the end of the file. Read it from the end:

```
ext | ext_len | "HARR" | mode | nonce (24) | orig_size (u64 big endian) | 8 bytes | "HARR"
```

- Length = 50 + length of the extension (e.g. 54 for `.jpg`). Files without an extension have 50.
- `orig_size` + footer length = current file size, which is a strong check.
- The 8 bytes after the size start with `0x00001000` (4096) in head mode.

Special cases:

- **Originally empty files**: the whole file is the footer:
  `"HARR" | 0x01 | nonce(24) | size u32 = 0 | ext | ext_len | "HARR"` (38 + ext_len bytes).
- **Tiny files**: encrypted completely, with an authentication tag; their content is gone:
  `"HARR" | 0x01 | nonce(24) | L u32 | ciphertext+tag (L) | u32 | ext | ext_len | "HARR"`,
  original size = L − 16. The ransomware creates a new file and deletes the old one, so
  Synology Drive keeps the old version under the old name.

`scripts/analyze.py` (`parse_footer`) handles all three.

## Why the original bytes are still on a Btrfs volume

Btrfs is copy-on-write. When the ransomware overwrites the first 4 KiB of a file *in place*,
Btrfs writes those 4 KiB to a **new** block and points the first 4 KiB of the file at it.
The rest of the file still points into the **old** extent, so the whole old extent, including
its original first 4 KiB, stays allocated and is never overwritten.

A typical encrypted file's block map after the attack:

| file bytes | points to |
|---|---|
| 0 – 4095 | new 4 KiB block (encrypted) |
| 4096 – … | the original extent, at offset 4096 |
| last block | new block: end of the file + footer |

The original file is simply the old extent's bytes `[0, orig_size)`. `analyze.py` finds, for
every encrypted range, an older extent (generation before the attack) that covers the same
file range, and `restore.py` assembles the file from those pieces. In head mode, bytes that
were never touched are read from wherever the file points now.

This also explains the reports in the forum that carving tools (UFS Explorer with IntelliRAW)
find complete files on a single mirror drive but without names [#57]: the data is there,
and the filesystem metadata tells us which old extent belongs to which file and name.

## What cannot be restored this way

- **Tiny files** (up to about 2 KiB) are stored *inline* in the metadata, not in extents. The
  attack replaces them completely. Only another copy (Synology Drive, backups) helps.
- **ext4 volumes**: ext4 overwrites in place, the old bytes are gone.
- Old extents that were **freed and reused**: if a file was rewritten completely (not in place),
  or the volume kept running for a long time after the attack, the old data may be overwritten.
  On USB drives formatted ext4 by DSM, the first 64 KiB got new blocks and the old ones were
  freed; in 99.9 % of cases they had already been reused.
- Btrfs **lzo** compression (zstd and zlib are supported).

## What the ransomware did besides encrypting (from one attack log)

- Got in through a QuickConnect login with credentials leaked elsewhere; 2FA was off [#20].
- Dropped a self-extracting shell script with a binary payload and ran it as root.
- Registered with its command server, then: deleted Btrfs snapshots, stopped Hyper Backup,
  Hybrid Share, Cloud Sync and Snapshot Replication, and emptied the recycle bins.
- **Deleted backup folders** outright instead of encrypting them (where deleting timed out, it
  encrypted them). `scan_old.py` can find such deleted files in old metadata.
- Encrypted about 780,000 files in under 3 hours.
- Installed **persistence**: it tried to run again every night at 00:00 for weeks afterwards.
  Never start the old DSM installation with network access again; reinstall from scratch.
