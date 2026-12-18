# nsm-btrfs-restore

Restore files encrypted by the **NSM / HRR ransomware** on a **Synology NAS with a Btrfs
volume**: byte for byte, with their original names and folders, **without the key**.

The ransomware overwrites only part of each file in place (usually the first 4 KiB). Btrfs is
copy-on-write, so the original bytes are still on the disk, and the filesystem metadata says
which ones belong to which file. These scripts read that metadata from the drive (read-only),
put each file back together and verify the result. Details: [docs/FORMAT.md](docs/FORMAT.md).

**Result on one real case** (DS220+, 2 × 12 TB SHR, about 780,000 encrypted files):

- 397,000 files (7.4 TB, mostly photos and videos) restored **byte for byte**. 388 of them
  could be compared with pre-attack copies: all 388 identical.
- 302,000 more (small files) from Synology Drive versions, 17,000 were never encrypted.
- Lost: about 12,000 tiny files (under 8 KB) without any other copy.
- Decode tests of thousands of random photos, videos, PDFs and archives: all fine, except files
  that were already broken before the attack.
- Plus files the ransomware had **deleted** (backup folders), found in old metadata.

> **Want help?** Clone this repository and start [Claude Code](https://claude.com/claude-code)
> inside it (`cd nsm-btrfs-restore && claude`). The [CLAUDE.md](CLAUDE.md) file gives it the whole
> background, the safety rules and the known pitfalls, so it can guide you step by step, read
> the outputs with you and adapt the commands to your setup. Tell it your NAS model, how many
> drives you have, and what else you can use as a destination.

## Does this apply to you?

- [ ] Your files were renamed to `*.nsm` (or `*.hrr`) and there is a `READ_ME_UNLOCK_FILES.txt`.
- [ ] The volume is **Btrfs** (DSM default since DSM 6 on most models). ext4: this cannot help.
- [ ] You can read at least one drive on a PC (Linux, or Windows with WSL2).

Check a file: the last 4 bytes of an encrypted file are `HARR` (`tail -c 4 file.nsm`).
File names, hashes and the C2 address of one attack are listed in
[docs/FORMAT.md](docs/FORMAT.md#indicators-of-compromise-attack-of-2026-08-21).

## Before anything else

1. **Shut the NAS down and keep it off.** The ransomware installs itself to run again (every
   night in the case we saw). Every write to the volume can overwrite old data you need.
2. **Never boot the old DSM installation with network access again.** Rebuild it from scratch later.
3. Change every password that was used on the NAS, the Synology account and QuickConnect.
4. Take the drives out and label them (bay 1, bay 2, ...). Note their serial numbers.
5. Do **not** let any tool "repair" anything: no `btrfs check --repair`, no `btrfs rescue`,
   no DSM "repair". On Windows, when it asks to **initialize** a disk: always **Cancel**.
6. Paid "recovery" companies in this case mostly just pay the attackers. Try this first.

## What you need

- A PC with Linux, or Windows 10/11 with WSL2 (Ubuntu). Packages:
  `sudo apt install mdadm lvm2 btrfs-progs python3 python3-zstandard python3-pil ffmpeg poppler-utils unzip exiftool`
- A way to connect the NAS drive: a free SATA port is best. USB adapters must support the drive size.
- **A destination** with as much free space as the data you want back. That can be a new drive,
  or (with a 2-drive mirror and no money for a new drive) the *second* mirror drive, which
  then gets wiped. That second option leaves you with **one** copy during the restore: only do it
  after the dry run looks good and after checking both drives' health (SMART). Use the
  healthier drive as the source.
- A few GB on your PC for the work folder (metadata databases).

## Step by step

All commands run as root in Linux / WSL (`sudo -i`). `scripts/` is this repository's folder.
Nothing up to step 6 writes to any drive except your work folder.

### 1. Attach the drive (read-only)

Windows / WSL, in an **administrator** PowerShell:

```powershell
Get-PhysicalDisk | Select DeviceId, FriendlyName, SerialNumber, Size   # find the NAS drive
wsl --mount \\.\PHYSICALDRIVE<N> --bare                                 # N = its DeviceId
```

Disk numbers change between reboots: always check the serial first. Keep a WSL window open
the whole time (when WSL stops, the drive setup is lost).

Then in WSL:

```sh
lsblk -o NAME,SIZE,SERIAL,MODEL          # find the drive's serial
sh scripts/nas-up.sh <SERIAL>            # sets everything read-only, assembles RAID + LVM
```

It prints the volume, usually `/dev/mapper/vg1-volume_1`, and its filesystem type (must be `btrfs`).
Mounting it normally will most likely fail ("invalid root flags", a Synology-specific flag).
That is fine: these tools don't mount, they read the metadata with `btrfs inspect-internal`.

### 2. Find the shares

Each shared folder is a Btrfs subvolume with a number:

```sh
V=/dev/mapper/vg1-volume_1
btrfs inspect-internal dump-tree -t root $V > /root/root.txt
python3 scripts/list_subvols.py /root/root.txt
```

Note the ID of each share you want (e.g. `259 ... Shared`). Hash-named subvolumes are usually
Docker; `@synologydrive` holds Synology Drive versions (see step 4).

### 3. Dry run (read-only)

```sh
sh scripts/dryrun.sh $V 259:Shared "257:Cold Storage" 306:homes
```

For each share this imports the metadata into `/root/nsm/db/<id>.sqlite` (set `WORK=` to change
the folder) and checks every encrypted file. The summary per file status:

| status | meaning |
|---|---|
| `E_OK` | every original byte found: will be restored byte for byte |
| `E_MISSING` | some bytes missing (`missing` column): restored with zero-filled gaps, or from another copy |
| `INLINE` | tiny file stored in the metadata, fully encrypted: only another copy helps |
| `FOOTER_BAD` | `.nsm` name, but no recognisable footer |
| `PLAIN` | not encrypted: copied as it is |

Reports: `/root/nsm/reports/`. Large shares take a while (the metadata dump of 665,000 files was 3.5 GB of text).

### 4. Other copies (optional, but do it)

```sh
python3 scripts/drive_match.py /root/nsm/db/*.sqlite
```

finds, for files method E cannot fully restore, an intact file with the same name and size
elsewhere on the NAS. If you used **Synology Drive** (with versioning), it keeps pre-attack
versions, and these are the best source for tiny files:

```sh
sh scripts/dryrun.sh $V 304:@synologydrive                     # the @synologydrive subvolume ID
python3 scripts/extract.py /root/nsm/db/304.sqlite /root/nsm/chunk.txt $V /root/nsm/drive \
    '/@sync/view/*/view-db.sqlite*' '/@sync/file/*/file-db.sqlite*'
python3 scripts/drive_match.py --view-db /root/nsm/drive/@sync/view/1/view-db.sqlite \
    --file-db /root/nsm/drive/@sync/file/<uuid>/file-db.sqlite \
    --home-db /root/nsm/db/306.sqlite --home-prefix /<user> /root/nsm/db/*.sqlite
```

Then `restore.py` also gets `--drive-db /root/nsm/db/304.sqlite --view-db <view-db.sqlite>`.
`scripts/verify_drive.py` compares Drive copies with the bytes method E recovers independently.

### 5. Test a few files

```sh
python3 scripts/extract.py /root/nsm/db/259.sqlite /root/nsm/chunk.txt $V /root/nsm/test '*/Photos/2019/*.jpg'
```

Open them on your PC. `scripts/verify_decode.py` rebuilds a random sample into a scratch folder
and decodes every file (photos, videos, PDFs, archives).

### 6. Prepare the destination (DESTRUCTIVE)

Skip this if the destination is already a mounted, empty filesystem. Otherwise:

```sh
sh scripts/prep-dest.sh <DEST-SERIAL> <SOURCE-SERIAL> /mnt/dest restore
```

This **wipes** the destination drive. It is chosen by serial, and the source serial must be
given too, so the two can't be swapped. Double-check both.

### 7. Restore

```sh
python3 scripts/restore.py --dest /mnt/dest --chunk /root/nsm/chunk.txt --device $V --dry-run \
    Shared=/root/nsm/db/259.sqlite "Cold Storage=/root/nsm/db/257.sqlite" homes=/root/nsm/db/306.sqlite
```

The arguments at the end are `NAME=database`: the folder name on the destination and the share's
database from step 3. When the dry run looks right, run the same command without `--dry-run`.

Run the `--dry-run` first: it resolves everything and writes nothing. The real run is
resumable (just run it again) and writes `/mnt/dest/_restore/manifest.sqlite` with each file's
source and md5. It went at about 90 MB/s, roughly a day for 7.5 TB.

Destination layout:

| folder | content |
|---|---|
| `<share>/...` | restored files under their original paths and names, original timestamps |
| `_unverified/<share>/...` | name+size matches from elsewhere that could not be cross-checked |
| `_damaged/<share>/...` | more than half of the file missing (gaps zero-filled) |
| `_restore/manifest.sqlite` | tables `done` (every file written) and `lost` (no source) |

`@eaDir` folders (Synology thumbnails, often hundreds of GB) are skipped; DSM rebuilds them.

### 8. Verify

```sh
python3 scripts/verify_dest.py /mnt/dest 3000
```

Checks that every file exists with the right size, reads back 3000 random files and compares
their md5, and decodes random photos, videos, PDFs, archives and RAW files.
`scripts/decode_all.py <folder>` decode-tests everything in a folder.

### 9. Deleted files (backup folders the ransomware removed)

```sh
python3 scripts/scan_old.py /root/nsm/chunk.txt $V /root/nsm/old.sqlite 259=/root/nsm/db/259.sqlite 306=/root/nsm/db/306.sqlite
python3 scripts/old_paths.py /root/nsm/old.sqlite 259=Shared=/root/nsm/db/259.sqlite 306=homes=/root/nsm/db/306.sqlite
python3 scripts/recover_deleted.py /root/nsm/old.sqlite /root/nsm/chunk.txt $V \
    /mnt/dest/_restore/manifest.sqlite /mnt/dest/_recovered_deleted --dry-run \
    259=Shared=/root/nsm/db/259.sqlite 306=homes=/root/nsm/db/306.sqlite
```

`scan_old.py` reads all metadata (tens of GB) looking for old tree blocks that still describe
deleted files. Files already restored (same name and size) are skipped. Drop `--dry-run` to write.
Files whose header doesn't match their type go to `_suspect/`. Some of what turns up may have
been deleted on purpose long ago, which is why it goes into its own folder.

### Afterwards

- Keep the source drive untouched until you have checked the restored files, ideally until you
  have a second copy.
- Reinstall DSM from scratch (wipe the drives), new passwords, **no QuickConnect** (or at least 2FA
  and a unique password), disable the `admin` account, enable auto-block, and turn on
  **immutable snapshots** (DSM 7.2+, Snapshot Replication). Keep one backup drive unplugged.

## Limitations

- One Btrfs device only. A RAID 1 / SHR-1 member works alone (`nas-up.sh`). For RAID 5/6 or SHR
  over several arrays, assemble the array with all (or all but one) drives first, read-only;
  the rest works the same on the resulting volume.
- Btrfs lzo compression is not supported (zstd and zlib are).
- Encrypted shared folders (eCryptfs) are not supported.
- The longer the NAS ran after the attack, the more old data may be overwritten.

## Self-test

```sh
sudo sh tests/selftest.sh
```

Builds a 2 GiB Btrfs image file, creates photos, a video and an archive, "attacks" them like the
ransomware does (both modes), deletes a file, runs the whole pipeline on it and compares every
restored file with the original. Touches no real drive.

## If method E can't restore a file

Header-rebuild tools from the forum, for files whose original start is gone:
[DrCastor/nsm-recovery](https://github.com/DrCastor/nsm-recovery) (video, JPEG) and NSM-Keyless
(Office, PDF). They reconstruct a plausible header; the result is usable but not the original.

## Credits

The victims in the BleepingComputer support thread who compared encrypted and original files and
worked out the footer and the encryption modes, and the one who noticed that a carving tool found
complete files on a single mirror drive, which led to this approach.

## Disclaimer

No warranty. These scripts only read from the source drive (every device is opened read-only and
set read-only at block level), but `prep-dest.sh` wipes the drive you name. Read what a command
does before running it, and make sure you name the right drive.

License: MIT, see [LICENSE](LICENSE).
