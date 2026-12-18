#!/bin/sh
# End-to-end self test on a throw-away Btrfs image (needs root for loop + mount).
# Touches no real drive: everything lives in $T (default /root/nsm-selftest), removed first.
#
#   sudo sh tests/selftest.sh
#
# 1. creates a 2 GiB Btrfs image with a subvolume "Shared" and some test files
# 2. "attacks" the files with tests/simulate_attack.py (head mode and region mode)
# 3. deletes one file afterwards, like the ransomware deleting backup folders
# 4. runs the read-only pipeline: dryrun.sh -> drive_match.py -> restore.py --dry-run -> restore.py
#    -> verify_dest.py -> scan_old.py -> old_paths.py -> recover_deleted.py
# 5. compares md5 of every restored file with the original
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); S="$HERE/../scripts"
T="${T:-/root/nsm-selftest}"
cleanup() { umount "$T/mnt" 2>/dev/null || true; [ -n "${LOOP:-}" ] && { blockdev --setrw "$LOOP"; losetup -d "$LOOP"; } 2>/dev/null || true; }
trap cleanup EXIT
rm -rf "$T"; mkdir -p "$T/mnt" "$T/orig"

truncate -s 2G "$T/img"
mkfs.btrfs -q "$T/img"
LOOP=$(losetup -f --show "$T/img"); blockdev --setrw "$LOOP"   # loop devices keep an old RO flag
mount "$LOOP" "$T/mnt"
btrfs -q subvolume create "$T/mnt/Shared"
D="$T/mnt/Shared"
python3 "$HERE/make_files.py" "$D"
(cd "$D" && find . -type f ! -path ./old/deleted.jpg -exec md5sum {} + | sort -k2) > "$T/orig/md5.txt"
md5sum "$D/old/deleted.jpg" | cut -d' ' -f1 > "$T/orig/deleted.md5"
btrfs filesystem sync "$T/mnt"; sync; sleep 1

python3 "$HERE/simulate_attack.py" "$D/Photos/2019/IMG_0001.jpg" "$D/Photos/2019/IMG_0002.jpg" \
  "$D/Photos/2019/clip.mp4" "$D/Photos/2019/pic.png" "$D/Docs/archive.zip:regions" "$D/Docs/tiny.txt"
btrfs filesystem sync "$T/mnt"; sync; sleep 1
# like the ransomware deleting backup folders after encrypting
rm "$D/old/deleted.jpg"; btrfs filesystem sync "$T/mnt"; sync
ls -R "$D" | head -30
umount "$T/mnt"
blockdev --setro "$LOOP"

echo "=== subvolumes"
btrfs inspect-internal dump-tree -t root "$LOOP" > "$T/root.txt" 2>/dev/null
python3 -I "$S/list_subvols.py" "$T/root.txt"
ID=$(python3 -I "$S/list_subvols.py" "$T/root.txt" | awk '$NF=="Shared"{print $1}')

echo "=== dry run"
WORK="$T/work" sh "$S/dryrun.sh" "$LOOP" "$ID:Shared"
python3 -I "$S/drive_match.py" "$T/work/db/$ID.sqlite"

echo "=== restore --dry-run"
mkdir -p "$T/dest"
python3 -I "$S/restore.py" --dest "$T/dest" --chunk "$T/work/chunk.txt" --device "$LOOP" --dry-run \
  "Shared=$T/work/db/$ID.sqlite"
echo "=== restore"
python3 -I "$S/restore.py" --dest "$T/dest" --chunk "$T/work/chunk.txt" --device "$LOOP" \
  "Shared=$T/work/db/$ID.sqlite"
python3 -I "$S/verify_dest.py" "$T/dest" 100

echo "=== deleted files"
python3 -I "$S/scan_old.py" "$T/work/chunk.txt" "$LOOP" "$T/work/old.sqlite" "$ID=$T/work/db/$ID.sqlite"
python3 -I "$S/old_paths.py" "$T/work/old.sqlite" "$ID=Shared=$T/work/db/$ID.sqlite"
python3 -I "$S/recover_deleted.py" "$T/work/old.sqlite" "$T/work/chunk.txt" "$LOOP" \
  "$T/dest/_restore/manifest.sqlite" "$T/deleted" "$ID=Shared=$T/work/db/$ID.sqlite"

echo "=== compare with the originals"
FAIL=0
while read -r sum path; do
  got=$(md5sum "$T/dest/Shared/${path#./}" 2>/dev/null | cut -d' ' -f1 || true)
  case "$path" in
    ./Docs/tiny.txt) exp="lost (tiny file stored inline: the attack overwrote it completely)";;
    *) exp="";;
  esac
  if [ "$got" = "$sum" ]; then echo "  OK    $path"
  elif [ -n "$exp" ]; then echo "  LOST  $path  - expected: $exp"
  else echo "  FAIL  $path"; FAIL=1; fi
done < "$T/orig/md5.txt"
got=$(md5sum "$T/deleted/Shared/old/deleted.jpg" 2>/dev/null | cut -d' ' -f1 || true)
if [ "$got" = "$(cat "$T/orig/deleted.md5")" ]; then echo "  OK    ./old/deleted.jpg (deleted after the attack)"
else echo "  FAIL  ./old/deleted.jpg (deleted file not recovered)"; FAIL=1; fi
[ $FAIL = 0 ] && echo "SELFTEST PASSED" || { echo "SELFTEST FAILED"; exit 1; }
