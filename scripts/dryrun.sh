#!/bin/sh
# Read-only dry run: import the metadata of each share and analyse every file.
# Nothing is written to the NAS drive; results go to $WORK (on your PC's disk).
#
# Usage: dryrun.sh <volume> ID:NAME [ID:NAME ...]
#   <volume>  the device printed by nas-up.sh, e.g. /dev/mapper/vg1-volume_1
#   ID:NAME   subvolume id and share name from list_subvols.py, e.g. 259:Shared "257:Cold Storage"
#
# Env: WORK=/root/nsm   work folder (SQLite DBs, chunk map, reports)
#      RESCAN=1         re-import metadata even if the DB already exists
#
# Output: $WORK/db/<id>.sqlite, $WORK/chunk.txt, $WORK/reports/summary_<id>.txt and summary_all.txt
set -u
V="${1:?volume device, e.g. /dev/mapper/vg1-volume_1}"; shift
[ $# -gt 0 ] || { echo "give at least one ID:NAME (see list_subvols.py)"; exit 1; }
S=$(cd "$(dirname "$0")" && pwd)
WORK="${WORK:-/root/nsm}"
mkdir -p "$WORK/db" "$WORK/reports"
[ -s "$WORK/chunk.txt" ] || btrfs inspect-internal dump-tree -t chunk "$V" > "$WORK/chunk.txt" 2>/dev/null

DBS=""
for entry in "$@"; do
  id=${entry%%:*}; name=${entry#*:}
  db="$WORK/db/$id.sqlite"
  echo "=== $(date '+%F %T') subvolume $id ($name)"
  if [ ! -s "$db" ] || [ "${RESCAN:-0}" = 1 ]; then
    btrfs inspect-internal dump-tree -t "$id" "$V" 2>/dev/null | python3 -I "$S/scan_tree.py" "$db"
  fi
  python3 -I "$S/analyze.py" "$db" "$WORK/chunk.txt" "$V" > "$WORK/reports/summary_$id.txt"
  cat "$WORK/reports/summary_$id.txt"
  DBS="$DBS $db"
done

# shellcheck disable=SC2086
python3 -I "$S/report.py" $DBS | tee "$WORK/reports/summary_all.txt"
echo "=== $(date '+%F %T') dry run done; reports in $WORK/reports"
