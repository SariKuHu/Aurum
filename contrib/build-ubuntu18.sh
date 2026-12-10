#!/bin/bash
# Build aurumd on Ubuntu 18.04 so the binary runs on the Vultr nodes (glibc 2.27).
set -eu
if [ -f /src/configure.ac ]; then
  rm -rf /tmp/work
  cp -a /src /tmp/work
  cd /tmp/work
fi
find . \( -name '*.o' -o -name '*.lo' -o -name '*.a' -o -name '*.la' \) -delete
rm -rf src/.deps src/secp256k1/.deps src/univalue/.deps autom4te.cache
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential libtool autotools-dev automake pkg-config bsdmainutils python3 \
  libssl-dev libevent-dev \
  libboost-system-dev libboost-filesystem-dev libboost-chrono-dev libboost-thread-dev \
  libdb5.3++-dev
./autogen.sh
./configure \
  --disable-tests --disable-bench --disable-fuzz \
  --without-gui --without-miniupnpc --disable-zmq \
  --with-incompatible-bdb \
  --prefix=/usr/local
make -j"$(nproc)" -C src aurumd aurum-cli aurum-tx acg-prove
mkdir -p /out
cp -a src/aurumd src/aurum-cli src/aurum-tx src/acg-prove /out/
file /out/aurumd || true
ldd /out/aurumd
/out/aurumd --version || true
