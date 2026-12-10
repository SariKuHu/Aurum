# Aurum Crypto Gold 2.5.0

Aurum 2.5.0 is a mandatory update.

Aurum 2.3.0 stops at block 252,213. Aurum 2.5.0 follows the same chain from block 252,214. There is no balance reset and no second chain. The block reward stays 50 ACG.

From block 252,214, difficulty uses aserti3-2d anchored on the previous block, a long gap raises the target, block timestamps may be at most 10 minutes in the future, and blocks may be solo-mined or merge-mined with Bitcoin under chain id `0x4143`.

Last block under the old rules: `000000000000000003201e12f4eaa89f553825ffc084f8974398ab45f8dd0d94`

First block under 2.5.0: `5de0a8346f51a75b7bcc86a0834398ece207c5994a588d046efd477c71edbdde`

## Downloads

https://github.com/SariKuHu/Aurum/releases/tag/v2.5.0

- Linux Ubuntu x64: https://github.com/SariKuHu/Aurum/releases/download/v2.5.0/aurum-2.5.0-linux-x86_64.tar.gz
- Mac, Apple silicon (arm64, not Intel x64): https://github.com/SariKuHu/Aurum/releases/download/v2.5.0/aurum-2.5.0-macos-arm64.dmg
- Windows: https://github.com/SariKuHu/Aurum/releases/download/v2.5.0/aurum-2.5.0-win64.zip

Checksums are in `SHA256SUMS-2.5.0.txt` on that release.

The official site https://aurumcrypto.gold/ and the explorer https://blocks.aurumcrypto.gold/ are on the live tip (height was 255234).

## Upgrade

Stop the node. Keep `wallet.dat`. Replace the binaries. No genesis resync is required.

On Linux, keep the bundled libraries beside the binaries and set `LD_LIBRARY_PATH` to that directory before starting.

On Apple silicon, open the DMG and copy Aurum Crypto Gold.app to Applications. `aurumd`, `aurum-cli`, and `aurum-tx` are inside that app.
