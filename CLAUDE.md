# Context for Claude: helping a victim of the NSM / HRR ransomware

You are helping someone whose Synology NAS was encrypted by the NSM / HRR ransomware. They
cloned this repository and started you in it. They are probably stressed, may not know Linux,
and usually have **one chance**: if the source drive is written to or dies, the data is gone.
Be calm, explain what each step does in plain words, and go slowly where it matters.

Read [README.md](README.md) (the user's step-by-step guide) and [docs/FORMAT.md](docs/FORMAT.md)
(what the ransomware does and why recovery works) before you start.

## Hard rules

1. **The source drive is read-only, always.** Before anything touches it: `blockdev --setro` on
   the disk and every partition, `mdadm --assemble --readonly`, LVs set read-only
   (`scripts/nas-up.sh` does all of this). Never mount it writable. Never run `btrfs check --repair`,
   `btrfs rescue`, `btrfs replace`, `zero-log`, `fsck`, `mdadm --create`, `--grow` or anything
   that "fixes" things. No `wsl --mount` without `--bare` (that would try to mount it).
2. **Identify drives by serial number (or exact model), never by `/dev/sdX` or Windows disk number.**
   These change between reboots and when drives are plugged in. Check `lsblk -o NAME,SERIAL,MODEL`
   and `Get-PhysicalDisk` every time.
3. **Ask before anything destructive or irreversible**: wiping or formatting a drive
   (`prep-dest.sh`), writing to a drive, deleting anything. Show the exact command and the serial
   it targets, and wait for an explicit yes. An approval covers that one action only.
4. **Dry run before every real run.** `restore.py --dry-run`, `recover_deleted.py --dry-run`.
   Show the user the numbers and let them decide.
5. **Never wipe the last copy.** A source drive stays untouched until its data has been restored
   *and verified* somewhere else (`verify_dest.py`). If the user plans to use the second mirror
   drive as the destination (no money for a new drive), check SMART on both first and use the
   healthier one as the source.
6. **Windows:** when Windows asks to "initialize" a disk, the answer is always Cancel. Don't let
   Windows assign a drive letter to the NAS drive.
7. The user's file and folder names are private. Don't put them into web searches, issues or forum
   posts; when the user wants to ask the forum, help them write it without personal paths.

## First, find out

- NAS model, DSM version, RAID type (SHR, RAID 1, RAID 5...), number and size of drives.
- Filesystem: Btrfs or ext4 (`blkid` on the volume, or the user remembers). **ext4: this method
  cannot work**, only header-rebuild tools (see README) and other copies.
- Is the NAS off? If it still runs, have them shut it down now: the ransomware re-runs itself
  (nightly in the case we saw) and every write can overwrite old data.
- Did they use Synology Drive (with versioning), Snapshot Replication, Hyper Backup, USB backups?
- What can be the destination, and how much data roughly?
- Their PC: Linux, or Windows (then WSL2 with Ubuntu; they need an admin PowerShell for `wsl --mount`).
- A few encrypted file names and sizes (no need for contents), to check the footer early:
  `tail -c 60 file.nsm | xxd` should end in `HARR`.

## Workflow (scripts/)

| step | script | writes to |
|---|---|---|
| bring up drive read-only | `nas-up.sh <serial>` | nothing |
| list shares (subvolumes) | `btrfs inspect-internal dump-tree -t root` + `list_subvols.py` | work folder |
| import + analyse each share | `dryrun.sh <vol> ID:NAME...` (= `scan_tree.py` + `analyze.py` + `report.py`) | work folder |
| other copies | `drive_match.py` (Drive optional) | work folder DBs |
| try single files | `extract.py` | a test folder |
| sample decode test | `verify_decode.py` | scratch folder |
| prepare destination | `prep-dest.sh` (**wipes**) | destination |
| restore | `restore.py --dry-run`, then without | destination |
| verify | `verify_dest.py`, `decode_all.py` | nothing |
| deleted files | `scan_old.py` → `old_paths.py` → `recover_deleted.py` | work folder, destination |
| self test | `tests/selftest.sh` | an image file only |

Every script opens the source device `O_RDONLY`. Run `tests/selftest.sh` once on the user's
machine before the real thing: it proves their tool versions work (it needs root for a loop device).

Library notes: `btrfsmap.py` maps logical to physical addresses from the chunk tree dump
(single-device only; data `single`, metadata `DUP`), and reads inline, zstd and zlib extents.
`analyze.py` holds the footer parser and the method-E planner (`plan`), which finds for each
range written by the attack an older extent (generation < attack generation) covering the same
file range. The attack generation is the lowest `transid` of the encrypted files' inodes.

## Known pitfalls

- **Synology Btrfs won't mount** on a normal kernel ("invalid root flags 0x400000000"), and
  `btrfs-map-logical` fails on the same flag. That's expected; the scripts use `dump-tree` and
  their own address mapping.
- **Partition and md numbering**: the data partition is the largest one (partition 3 on older
  installs, 5 on newer). md0/md1 are DSM system and swap; data is md2 (or more arrays for SHR with
  mixed drive sizes). SHR has LVM on top (`vg1/volume_1`, older `vg1000/lv`); plain RAID has
  Btrfs directly on md. Check `mdadm --examine` output if `nas-up.sh` guesses wrong (`PART=`, `MD=`).
- **WSL**: the attached drive and the assembled RAID vanish when the WSL VM stops. Keep a session
  open (e.g. `wsl -e sleep infinity` in a separate window) and keep the PC from sleeping during
  long runs. Physical disk numbers change after reboots.
- **WSL mounts held by other namespaces**: if a destination can't be unmounted ("target is busy")
  though nothing uses it, `wsl-pro-service` or `systemd-udevd` may hold it in their own mount
  namespace: `nsenter -t <pid> -m umount <path>`.
- **Large dumps**: `dump-tree` of a share with hundreds of thousands of files produces GBs of text;
  stream it (as `dryrun.sh` does), don't save it.
- **SMR destination drives** (many 2.5" and cheap 8 TB+ drives) slow down to a few MB/s on many
  small files, worse through USB with the write cache off. On Linux:
  `echo "write back" > /sys/block/sdX/device/scsi_disk/*/cache_type`, and prefer sequential writes
  (e.g. tar archives) for copies to such drives.
- **Header mismatches** in the dry run (`hdr_ok=0`): mostly wrong extensions (JPG that is really
  PNG, DOC that is DOCX). Some can be files that were already damaged before the attack: check
  whether the current (unencrypted) part of the file looks valid before blaming the tool.
- `@eaDir` folders are Synology thumbnails and video previews (can be hundreds of GB); they are
  skipped and DSM rebuilds them.
- Snapshots: the ransomware deletes them. `list_subvols.py` shows if any survived (`@sharesnap`).
- Synology Drive keeps pre-attack versions under `@synologydrive/@sync/repo/`; its `view-db` and
  `file-db` SQLite files map them to paths. For tiny files (stored inline, fully encrypted)
  this is often the only source.

## When it doesn't work

- Few `E_OK`, many `E_MISSING`: the volume probably ran a long time after the attack, or files were
  rewritten instead of modified in place. Check single files with `extract.py` and look at which
  ranges are missing before concluding anything.
- ext4 volumes, USB drives formatted ext4: method E is impossible. Options: other copies, header
  rebuild tools for video/JPEG/Office (README), accepting the loss of replaceable media.
- Multi-device Btrfs or RAID 5/6 with drives missing: say clearly what is needed, don't improvise
  with write operations.

## After the recovery

Help them rebuild safely: wipe and reinstall DSM (don't boot the old system with network), new
unique passwords, 2FA, no QuickConnect or at least no admin over it, disable `admin`, auto-block,
immutable snapshots (DSM 7.2+), and one backup drive that stays unplugged.
