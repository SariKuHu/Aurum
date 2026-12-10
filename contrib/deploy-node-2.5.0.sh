#!/bin/bash
# Install Aurum Crypto Gold 2.5.0 on Linux (Ubuntu 18.04+).
# Run on node01, node03/explorer, or any seed after backing up wallet.dat.
set -eu

DIST="${ACG_DIST:-/root/acg-2.5-dist}"
BAK="${ACG_BACKUP:-/root/acg-backup-$(date +%Y%m%d)}"
DATADIR="${ACG_DATADIR:-/root/.aurum}"
PEER_24="${ACG_PEER_24:-57.129.180.69}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root." >&2
  exit 1
fi
if [ ! -x "$DIST/bin/aurumd" ] || [ ! -d "$DIST/lib" ]; then
  echo "Missing $DIST/bin/aurumd or $DIST/lib. Copy acg-2.5-dist from the bridge." >&2
  exit 1
fi

systemctl stop aurumd 2>/dev/null || true
for _ in $(seq 1 30); do
  pgrep -x aurumd >/dev/null || break
  sleep 2
done
if pgrep -x aurumd >/dev/null; then
  echo "aurumd did not stop." >&2
  exit 1
fi

mkdir -p "$BAK"
if [ -f /usr/bin/aurumd ] && [ ! -f "$BAK/aurumd.2.3.0" ]; then
  cp -a /usr/bin/aurumd /usr/bin/aurum-cli /usr/bin/aurum-tx "$BAK/" 2>/dev/null || true
fi
if [ -d "$DATADIR" ] && [ ! -d "$BAK/datadir-snapshot" ]; then
  cp -a "$DATADIR/wallet.dat" "$BAK/wallet.dat" 2>/dev/null || true
  cp -a "$DATADIR/aurum.conf" "$BAK/aurum.conf" 2>/dev/null || true
fi

install -d /usr/lib/aurum
cp -a "$DIST/lib/." /usr/lib/aurum/
cp -a "$DIST/bin/aurumd" "$DIST/bin/aurum-cli" "$DIST/bin/aurum-tx" /usr/lib/aurum/
for name in aurumd aurum-cli aurum-tx; do
  cat > "/usr/bin/$name" << EOF
#!/bin/sh
export LD_LIBRARY_PATH=/usr/lib/aurum\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}
exec /usr/lib/aurum/$name "\$@"
EOF
  chmod 755 "/usr/bin/$name"
done

if [ -f "$DATADIR/aurum.conf" ] && ! grep -q "^addnode=$PEER_24" "$DATADIR/aurum.conf"; then
  printf '\n# Aurum 2.5.0: public 2.4-compatible peer\naddnode=%s\n' "$PEER_24" >> "$DATADIR/aurum.conf"
fi

UNIT=/etc/systemd/system/aurumd.service
if [ -f "$UNIT" ]; then
  sed -i '/^ProtectHome=/d; /^ProtectSystem=/d' "$UNIT"
fi

if [ -f "$DIST/acg-tip-watch.sh" ]; then
  install -d /usr/local/bin
  cp "$DIST/acg-tip-watch.sh" /usr/local/bin/
  chmod 755 /usr/local/bin/acg-tip-watch.sh
  cp "$DIST/acg-tip-watch.service" "$DIST/acg-tip-watch.timer" /etc/systemd/system/ 2>/dev/null || true
  systemctl daemon-reload
  systemctl enable --now acg-tip-watch.timer 2>/dev/null || true
fi

systemctl daemon-reload
systemctl reset-failed aurumd 2>/dev/null || true
systemctl start aurumd
echo "Started aurumd $(aurumd --version 2>/dev/null | head -1 || true)"
echo "Wait for sync: aurum-cli -datadir=$DATADIR getblockcount"
echo "Expect height past 252214 then tip near Shears explorer (255234+)."