#!/bin/sh
# Bring up the data volume of ONE Synology NAS drive READ-ONLY (Linux / WSL2).
#
# Usage: nas-up.sh <serial>
#   <serial>  serial number of the NAS drive as shown by `lsblk -o NAME,SERIAL`
#
# Every block device is set read-only BEFORE anything else touches it.
# Made for one member of a RAID 1 / SHR-1 mirror (2-bay NAS). RAID 5/6, or SHR that
# spans several arrays, needs (almost) all drives - see the README.
#
# Env overrides (normally auto-detected):
#   PART=sdX3     data partition (the largest partition: 3 on older DSM installs, 5 on newer)
#   MD=/dev/md2   md device to assemble into
set -eu
SERIAL="${1:?serial of the NAS drive (lsblk -o NAME,SERIAL)}"
MD="${MD:-/dev/md2}"

DISK=$(lsblk -dno NAME,SERIAL | awk -v s="$SERIAL" '$2==s{print $1}')
[ -n "$DISK" ] || { echo "drive $SERIAL not attached (WSL: run wsl --mount \\\\.\\PHYSICALDRIVEn --bare first)"; exit 1; }
DEV=/dev/$DISK

for d in $DEV $DEV[0-9]*; do [ -b "$d" ] && blockdev --setro "$d"; done

if [ -z "${PART:-}" ]; then
  PART=$(lsblk -lnbo NAME,SIZE,TYPE "$DEV" | awk '$3=="part"{print $2, $1}' | sort -n | tail -1 | cut -d' ' -f2)
fi
echo "data partition: /dev/$PART"
mdadm --examine "/dev/$PART" | grep -E 'Raid Level|Array State|Name :' || true

if ! grep -q "^$(basename "$MD") " /proc/mdstat; then
  mdadm --assemble --readonly --run "$MD" "/dev/$PART"
fi
blockdev --setro "$MD"

VOL="$MD"
if [ "$(blkid -p -s TYPE -o value "$MD" 2>/dev/null)" = LVM2_member ]; then   # SHR: LVM on md
  VG=$(pvs --noheadings -o vg_name "$MD" | tr -d ' ')
  vgchange -ay "$VG" >/dev/null
  for l in /dev/mapper/"$VG"-*; do blockdev --setro "$l"; done
  # the data volume is the largest LV (vg1/volume_1 or vg1000/lv)
  VOL=$(lvs --noheadings --units b --nosuffix -o lv_dm_path,lv_size "$VG" | sort -k2 -n | tail -1 | awk '{print $1}')
fi

echo "--- read-only check (RO must be 1 everywhere):"
lsblk -o NAME,RO,SIZE,TYPE,FSTYPE "$DEV"
echo "filesystem type: $(blkid -p -s TYPE -o value "$VOL" 2>/dev/null || echo unknown)"
echo "volume: $VOL"
