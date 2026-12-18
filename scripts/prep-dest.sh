#!/bin/sh
# DESTRUCTIVE: wipes a destination drive and creates one ext4 filesystem on it.
# The drive is chosen by serial (or exact model), never by /dev name, and the protected
# source drive must also be named so the two can never be confused.
# Usage: prep-dest.sh <destination> <protected-source> [mountpoint=/mnt/b] [label=restore]
#   <destination>, <protected-source>: a serial (e.g. ZL2XXXXX) or "model:<exact model>"
#   (USB enclosures often hide the serial from Linux, e.g. "model:Backup+ Hub BK").
# Env: INODE_RATIO=bytes-per-inode (default: mkfs default), MKFS_OPTS=extra mkfs.ext4 options
set -eu
DST="${1:?destination serial or model:...}"; SRC="${2:?protected source serial or model:...}"
MNT="${3:-/mnt/b}"; LABEL="${4:-restore}"
[ "$DST" != "$SRC" ] || { echo "destination == source"; exit 1; }

find_dev() {   # prints the disk name; fails unless exactly one disk matches
  case "$1" in
    model:*) m="${1#model:}"; r=$(lsblk -dno NAME,MODEL | awk -v m="$m" '{n=$1; $1=""; sub(/^ /,""); if ($0==m) print n}') ;;
    *)       r=$(lsblk -dno NAME,SERIAL | awk -v s="$1" '$2==s{print $1}') ;;
  esac
  [ "$(printf '%s\n' "$r" | grep -c .)" = 1 ] || { echo "need exactly one disk for '$1', found: '$r'" >&2; return 1; }
  echo "$r"
}
D=$(find_dev "$DST")
S=$(find_dev "$SRC" 2>/dev/null || echo none)
[ "$D" != "$S" ] || { echo "same device"; exit 1; }
DEV=/dev/$D
# refuse if anything on the destination is in use (assembled md, LVM, mounted)
if ls /sys/block/$D/${D}*/holders/* >/dev/null 2>&1 || grep -q "$D" /proc/mdstat 2>/dev/null || grep -q "^$DEV" /proc/mounts; then
  echo "$DEV is in use - refusing"; exit 1
fi
echo "Wiping $DEV ($DST, $(lsblk -dno SIZE,MODEL $DEV)); protected $SRC is /dev/$S and is not touched."
for d in $DEV $DEV[0-9]*; do blockdev --setrw "$d"; done
for p in $DEV[0-9]*; do [ -b "$p" ] && wipefs -a "$p"; done
wipefs -a "$DEV"
printf 'label: gpt\ntype=linux, name="%s"\n' "$LABEL" | sfdisk -q "$DEV"
partprobe "$DEV" 2>/dev/null || true; sleep 2
mkfs.ext4 -q -F -m 0 ${INODE_RATIO:+-i $INODE_RATIO} ${MKFS_OPTS:-} -L "$LABEL" ${DEV}1
mkdir -p "$MNT" && mount ${DEV}1 "$MNT"
df -h "$MNT"
