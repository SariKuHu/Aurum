#!/usr/bin/env bash
# Cross-compile the Aurum 2.5.0 Windows GUI wallet.
# Intended to run inside Ubuntu 18.04, which is the mingw toolchain this
# Bitcoin Core 0.21-era depends/ tree was written for (Qt 5.9.8).
set -euo pipefail

cd /src
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C

if [ -f /etc/apt/sources.list ]; then
  sed -i \
    -e 's|https\?://archive.ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \
    -e 's|https\?://security.ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' \
    /etc/apt/sources.list
fi

apt-get update
apt-get install -y \
  build-essential \
  autoconf \
  automake \
  libtool \
  autotools-dev \
  pkg-config \
  bsdmainutils \
  curl \
  ca-certificates \
  python3 \
  git \
  g++-mingw-w64-x86-64 \
  binutils-mingw-w64-x86-64 \
  zip \
  patch \
  xz-utils \
  file \
  binutils
update-ca-certificates || true

update-alternatives --set x86_64-w64-mingw32-g++ /usr/bin/x86_64-w64-mingw32-g++-posix
update-alternatives --set x86_64-w64-mingw32-gcc /usr/bin/x86_64-w64-mingw32-gcc-posix
x86_64-w64-mingw32-g++ -v
df -h

jobs="$(nproc)"
make -C depends -j"${jobs}" HOST=x86_64-w64-mingw32
# The installed prefix is depends/x86_64-w64-mingw32. Drop the build trees
# before compiling Aurum so the runner disk does not fill up.
rm -rf depends/work depends/sources depends/built
df -h

./autogen.sh
CONFIG_SITE="${PWD}/depends/x86_64-w64-mingw32/share/config.site" \
  ./configure --prefix=/ \
    --enable-reduce-exports \
    --disable-tests \
    --disable-bench \
    --disable-gui-tests
make -j"${jobs}"

mkdir -p dist
cp -a src/aurumd.exe src/aurum-cli.exe src/aurum-tx.exe src/qt/aurum-qt.exe dist/
x86_64-w64-mingw32-strip --strip-unneeded dist/*.exe

# Bundle non-Windows DLLs so the static-ish depends build still starts if
# libgcc/libstdc++/winpthread were linked dynamically.
python3 - << 'PY'
import glob, os, shutil, subprocess
skip = {
    "kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll", "shell32.dll",
    "ole32.dll", "oleaut32.dll", "ws2_32.dll", "crypt32.dll", "iphlpapi.dll",
    "shlwapi.dll", "comctl32.dll", "comdlg32.dll", "imm32.dll", "winmm.dll",
    "version.dll", "mpr.dll", "netapi32.dll", "setupapi.dll", "uxtheme.dll",
    "dwmapi.dll", "wtsapi32.dll", "userenv.dll", "bcrypt.dll", "ntdll.dll",
    "rpcrt4.dll", "msvcrt.dll", "gdiplus.dll", "oleacc.dll", "dnsapi.dll",
    "mswsock.dll", "hid.dll", "opengl32.dll", "glu32.dll", "psapi.dll",
    "wsock32.dll", "normaliz.dll", "winhttp.dll", "secur32.dll", "sspicli.dll",
    "cfgmgr32.dll", "powrprof.dll", "combase.dll", "propsys.dll", "nsi.dll",
    "winspool.drv",
}
search = []
search += glob.glob("/usr/lib/gcc/x86_64-w64-mingw32/*/lib*.dll")
search += glob.glob("/usr/x86_64-w64-mingw32/lib/*.dll")
search += glob.glob("/usr/x86_64-w64-mingw32/bin/*.dll")
search += glob.glob("depends/x86_64-w64-mingw32/bin/*.dll")
byname = {}
for path in search:
    byname.setdefault(os.path.basename(path).lower(), path)
missing = []
seen = set()
for exe in sorted(glob.glob("dist/*.exe")):
    out = subprocess.check_output(["x86_64-w64-mingw32-objdump", "-p", exe], text=True, errors="replace")
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("DLL Name:"):
            continue
        name = line.split(":", 1)[1].strip()
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        print(f"import {exe}: {name}")
        if key in skip or key.startswith("api-ms-win-"):
            continue
        src = byname.get(key)
        if not src:
            missing.append(name)
            continue
        shutil.copy2(src, os.path.join("dist", os.path.basename(src)))
        print(f"  bundled {src}")
if missing:
    raise SystemExit("missing runtime DLLs: " + ", ".join(missing))
PY

if ! x86_64-w64-mingw32-objdump -p dist/aurum-qt.exe | grep -q 'Windows GUI'; then
  echo "aurum-qt.exe is not a Windows GUI subsystem binary"
  x86_64-w64-mingw32-objdump -p dist/aurum-qt.exe | grep -i subsystem || true
  exit 1
fi
if ! strings dist/aurum-qt.exe | grep -q '2.5.0'; then
  echo "aurum-qt.exe does not contain version 2.5.0"
  exit 1
fi

cat > dist/README.txt << 'EOF'
Aurum Crypto Gold 2.5.0 for 64-bit Windows

This is version 2.5.0, not 2.3.0.

To upgrade a wallet you already have:
- Stop Aurum.
- Replace aurum-qt.exe, aurumd.exe, aurum-cli.exe, and aurum-tx.exe with the copies in this zip. Keep any DLLs from this zip beside them.
- Keep wallet.dat.
- No genesis resync is required.

aurum-qt.exe is the graphical wallet. aurumd.exe is the node.
EOF

rm -f /src/aurum-2.5.0-win64.zip
(
  cd dist
  zip -9 -r /src/aurum-2.5.0-win64.zip .
)
unzip -l /src/aurum-2.5.0-win64.zip
unzip -l /src/aurum-2.5.0-win64.zip | grep -q 'aurum-qt.exe'
chmod a+r /src/aurum-2.5.0-win64.zip
file dist/*.exe || true
ls -lh /src/aurum-2.5.0-win64.zip dist
