#!/usr/bin/env python3
"""Create real, decodable test files (so the decode checks mean something).
Usage: make_files.py <dir>     (needs Pillow and ffmpeg)"""
import os, subprocess, sys, zipfile
from PIL import Image

d = sys.argv[1]
for sub in ("Photos/2019", "Docs", "old"):
    os.makedirs(os.path.join(d, sub), exist_ok=True)


def noise(w, h):
    return Image.frombytes("RGB", (w, h), os.urandom(w * h * 3))


noise(1200, 900).save(f"{d}/Photos/2019/IMG_0001.jpg", quality=95)
noise(1600, 1200).save(f"{d}/Photos/2019/IMG_0002.jpg", quality=90)
noise(320, 320).save(f"{d}/Photos/2019/pic.png")
noise(1000, 800).save(f"{d}/old/deleted.jpg", quality=95)
with zipfile.ZipFile(f"{d}/Docs/archive.zip", "w", zipfile.ZIP_STORED) as z:
    for i in range(4):
        z.writestr(f"part{i}.bin", os.urandom(600000))
with open(f"{d}/Docs/notes.txt", "wb") as f:
    f.write(os.urandom(51200))
with open(f"{d}/Docs/tiny.txt", "wb") as f:
    f.write(b"Hi, this is a tiny file.\n" * 4)
subprocess.run(["ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=25",
                "-f", "lavfi", "-i", "sine=frequency=440", "-t", "6", "-c:v", "libx264",
                "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", f"{d}/Photos/2019/clip.mp4"], check=True)
