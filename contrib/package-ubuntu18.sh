#!/bin/bash
set -eu
cp /out/acg_prove.cpp /tmp/work/src/acg_prove.cpp
make -C /tmp/work/src acg-prove
strip --strip-unneeded /tmp/work/src/aurumd /tmp/work/src/aurum-cli /tmp/work/src/aurum-tx /tmp/work/src/acg-prove
mkdir -p /out/bin /out/lib
cp -a /tmp/work/src/aurumd /tmp/work/src/aurum-cli /tmp/work/src/aurum-tx /tmp/work/src/acg-prove /out/bin/
python3 << 'PY'
import os, subprocess, shutil
root = "/out/lib"
os.makedirs(root, exist_ok=True)
seen = set()
queue = ["/tmp/work/src/aurumd", "/tmp/work/src/aurum-cli", "/tmp/work/src/acg-prove"]
skip = ("libc.so", "libpthread", "libdl.so", "libm.so", "librt.so", "ld-linux", "libstdc++", "libgcc_s")
while queue:
    path = queue.pop()
    if path in seen:
        continue
    seen.add(path)
    try:
        out = subprocess.check_output(["ldd", path], universal_newlines=True, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        continue
    for line in out.splitlines():
        if "=>" not in line:
            continue
        parts = line.strip().split()
        if len(parts) < 3 or not parts[2].startswith("/"):
            continue
        lib = parts[2]
        base = os.path.basename(lib)
        if any(token in base for token in skip):
            continue
        real = os.path.realpath(lib)
        for src in (lib, real):
            dest = os.path.join(root, os.path.basename(src))
            if not os.path.exists(dest):
                shutil.copy(src, dest)
        if real not in seen:
            queue.append(real)
print("libs", " ".join(sorted(os.listdir(root))))
PY
export LD_LIBRARY_PATH=/out/lib
/out/bin/aurumd --version
/out/bin/acg-prove /out/acg_vectors.txt
