# Aurum 2.5.0 operator runbook

Consensus rules and upgrade summary: [acg-2.5.0.md](../doc/acg-2.5.0.md) (also published at https://wallet.aurumcrypto.gold/aurum-2.5.0.txt).

## What is already live

| Host | Role | Status |
|------|------|--------|
| 208.73.204.133 | wallet.aurumcrypto.gold | **2.5.0** at live tip (255234+). Backup: `/root/acg-backup-20261210` |
| 95.217.192.234 | bridge | Build tree: `/root/aurum-out/` (`bin/`, `lib/`). Docker image `acgbuilt` |
| 45.32.74.196 | node01 | **2.5.0** at live tip. Admin SSH **TCP 22456** (not 22). `acg-tip-watch.timer` enabled |
| 45.77.111.230 | node03 / blocks.aurumcrypto.gold | **2.5.0** daemon; public API height matches Shears. Admin SSH **TCP 22456** |
| 162.245.191.115 | node02 | SSH **closed** |
| 216.158.235.102 | node04 | SSH **open**, this deploy key **not authorized** |

## Deploying remaining seeds

node01 and the explorer VM are already on 2.5.0. For node02/node04 or a fresh host:

1. **SSH**: node01 and explorer use **TCP 22456** with the AriSSH key (port 22 may stay filtered). Use Vultr console if keys fail.
2. Copy the deploy bundle to the host (from bridge):

```bash
# On bridge 95.217.192.234
tar czf /root/acg-2.5-dist.tgz -C /root aurum-out/bin aurum-out/lib
# Also copy contrib scripts into a single folder:
mkdir -p /root/acg-2.5-dist/bin /root/acg-2.5-dist/lib
cp -a /root/aurum-out/bin/* /root/acg-2.5-dist/bin/
cp -a /root/aurum-out/lib/* /root/acg-2.5-dist/lib/
# Add deploy-node-2.5.0.sh, acg-tip-watch.* from the Aurum repo contrib/
```

3. On **node01** and **explorer**, as root:

```bash
bash deploy-node-2.5.0.sh
```

4. Remove `ProtectHome=true` from `aurumd.service` if the daemon cannot see `/root/.aurum` (already handled by the script).

5. If old 2.3.0 peers block header download, disconnect them:

```bash
aurum-cli disconnectnode "node01.aurumcrypto.gold"
# repeat for other 2.3.0 addnodes until a 2.4/2.5 peer supplies headers
```

Public peer that carries the live chain: `57.129.180.69:9889` (addnode is added by the install script).

## Explorer (blocks.aurumcrypto.gold)

After `aurumd` on **45.77.111.230** reaches the live tip:

1. Restart the **iquidus** (or Node) explorer process that proxies `/api/getblockcount`.
2. Confirm: `curl -A 'Mozilla/5.0' https://blocks.aurumcrypto.gold/api/getblockcount` matches `https://acg-explorer.shears.co.uk/api/getblockcount`.
3. If the origin **OOMs**: add swap, stop compiling on that VM, restart explorer only (not a second `aurumd`). Keep **P2P 9889** off Cloudflare; only HTTP(S) is proxied.

## node04

SSH works but **rejecting** the AriSSH key. Either add the public key in `authorized_keys` or run the same install via console, then re-test peering.

## Seeds / DNS

Do **not** point new wallets only at 2.3.0 seeds. After node01 and node03 run 2.5.0, DNS is correct again. If node04 cannot be upgraded, remove `node04.aurumcrypto.gold` from DNS and from `chainparams` seeds in a follow-up release.

## Tip-age monitoring

Install `acg-tip-watch.timer` on **node01** (plan target). Reference install is already on the wallet host. Copy `contrib/acg-tip-watch.*` and set `ACG_CLI=aurum-cli` with the correct `-datadir`.

## Binaries in repo workspace

- Linux (glibc 2.27): `aurum/release/linux-glibc2.27/` (+ `lib/`, set `LD_LIBRARY_PATH`)
- macOS arm64 daemon tools: `aurum/release/macos-arm64/`
- **Qt desktop wallet (macOS arm64)**: `aurum/release/macos-arm64/aurum-qt` (~14 MB, v2.5.0.0). Ship via GitHub Release with the daemon tarball; QR codes need `libqrencode` if you rebuild with `--with-gui=qt5` after installing it.

## Verification checklist

- [x] `getblockhash 252213` = `000000000000000003201e12f4eaa89f553825ffc084f8974398ab45f8dd0d94` (node01, explorer, wallet host)
- [x] `getblockhash 252214` = `5de0a8346f51a75b7bcc86a0834398ece207c5994a588d046efd477c71edbdde`
- [x] `getnetworkinfo` subversion contains `2.5.0`, protocol `110022` on upgraded hosts
- [x] Tip height matches Shears explorer (255234 at last check)
- [x] Official explorer API height matches tip (`/api/getblockcount` and `/ext/getsummary`)