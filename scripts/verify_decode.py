#!/usr/bin/env python3
"""Rebuild a random sample of method-E files into a scratch folder and fully decode them.

Usage: verify_decode.py <outdir> <chunk.txt> <device> <db>...   (env SAMPLE=photos:300,video:40,...)
Writes <outdir>/_verify.tsv with one line per file: result, check, ext, size, path.
Files whose header did not match its type (hdr_ok=0) are always included.
"""
import os, random, sqlite3, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from btrfsmap import ChunkMap
from analyze import file_segments, plan
from extract import write_file

IMG = {"jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp"}
VID = {"mp4", "mov", "mkv", "avi", "m2ts", "mts", "3gp", "m4v", "wmv", "mpg", "vob", "webm", "lrv", "mp3", "m4a", "wav"}
ZIP = {"zip", "docx", "xlsx", "pptx", "odt", "ods", "apk", "jar", "epub"}
RAW = {"cr2", "dng", "nef", "arw", "heic"}
GROUPS = {"photo": IMG, "video": VID, "pdf": {"pdf"}, "zip": ZIP, "raw": RAW}
SAMPLE = dict(x.split(":") for x in os.environ.get("SAMPLE", "photo:300,video:40,pdf:60,zip:40,raw:30").split(","))
MAX_FULL_DECODE = 400 << 20   # videos above this: probe + decode 3 short windows


def run(cmd, timeout=900):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stderr or "") + (p.stdout or "")
    except subprocess.TimeoutExpired:
        return 1, "timeout"


def check(path, ext, size):
    e = ext.lower().lstrip(".")
    if e in IMG:
        from PIL import Image
        try:
            with Image.open(path) as im:
                im.load()
            return "ok", "pil-decode"
        except Exception as ex:
            return "FAIL", f"pil: {ex}"[:200]
    if e in VID:
        rc, out = run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path], 120)
        if rc or not out.strip():
            return "FAIL", f"ffprobe: {out.strip()[:200]}"
        if size <= MAX_FULL_DECODE:
            rc, out = run(["ffmpeg", "-v", "error", "-xerror", "-i", path, "-f", "null", "-"])
            return ("ok" if rc == 0 else "FAIL"), ("full-decode " + out.strip()[:150])
        try:
            dur = float(out.strip().split()[0])
        except ValueError:
            dur = 0.0       # container without duration (e.g. some VOB/MPG): check the start only
        for frac in ((0.0, 0.5, 0.95) if dur else (0.0,)):
            rc, out = run(["ffmpeg", "-v", "error", "-xerror", "-ss", str(dur * frac), "-i", path, "-t", "10", "-f", "null", "-"], 300)
            if rc:
                return "FAIL", f"decode@{frac}: {out.strip()[:150]}"
        return "ok", "probe+3 windows"
    if e == "pdf":
        rc, out = run(["pdftotext", "-q", path, "/dev/null"], 300)
        return ("ok" if rc == 0 else "FAIL"), "pdftotext " + out.strip()[:150]
    if e in ZIP:
        rc, out = run(["unzip", "-tqq", path], 300)
        return ("ok" if rc == 0 else "FAIL"), "unzip-t " + out.strip()[:150]
    if e in RAW:
        rc, out = run(["exiftool", "-q", "-q", "-validate", "-warning", "-error", "-a", path], 120)
        return ("ok" if rc == 0 else "FAIL"), "exiftool " + out.strip()[:150]
    return "skip", "no checker"


def main():
    outdir, chunk, dev, *dbs = sys.argv[1:]
    cmap = ChunkMap(chunk)
    fd = os.open(dev, os.O_RDONLY)
    lines = []
    for db in dbs:
        con = sqlite3.connect(db)
        attack_gen = con.execute("SELECT min(i.transid) FROM files f JOIN inodes i ON i.ino=f.ino "
                                 "WHERE f.status!='PLAIN'").fetchone()[0]
        rows = con.execute("SELECT ino, orig_path, orig_size, mode, ext, hdr_ok FROM files WHERE status='E_OK'").fetchall()
        picks = [r for r in rows if r[5] == 0]                     # always: header mismatches
        for g, exts in GROUPS.items():
            cand = [r for r in rows if (r[4] or "").lower().lstrip(".") in exts and r[5] != 0]
            picks += random.sample(cand, min(int(SAMPLE.get(g, 0)), len(cand)))
        print(f"{db}: {len(picks)} files to verify", file=sys.stderr, flush=True)
        for i, (ino, opath, osize, mode, ext, hdr) in enumerate(picks, 1):
            exts = con.execute("SELECT foff, gen, type, bytenr, disk_nr, eoff, nr, ram, comp, inline_size, leaf, itemoff, itemsize "
                               "FROM extents WHERE ino=? ORDER BY foff", (ino,)).fetchall()
            pieces, missing = plan(file_segments(exts), osize, attack_gen, mode)
            rel = opath.decode("utf-8", "surrogateescape").lstrip("/")
            out = os.path.join(outdir, os.path.basename(db).split(".")[0], rel)
            write_file(fd, cmap, pieces, osize, out)
            res, how = check(out, ext or "", osize)
            lines.append(f"{res}\thdr={hdr}\t{how}\t{ext}\t{osize}\t{os.path.basename(db)}:{rel}")
            os.remove(out) if osize > (200 << 20) else None   # keep small samples for viewing
            if i % 25 == 0:
                print(f"  {i}/{len(picks)}", file=sys.stderr, flush=True)
    with open(os.path.join(outdir, "_verify.tsv"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    from collections import Counter
    c = Counter((l.split("\t")[0], l.split("\t")[3].lower()) for l in lines)
    for k, v in sorted(c.items()):
        print(f"  {k[0]:5} {k[1]:8} {v}")


if __name__ == "__main__":
    main()
