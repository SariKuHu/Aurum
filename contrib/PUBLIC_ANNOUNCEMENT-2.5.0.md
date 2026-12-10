# Aurum Crypto Gold 2.5.0 — public announcement

**Copy below for Telegram, Discord, and social posts.**

---

🔶 **Aurum Crypto Gold (ACG) 2.5.0 is released**

If you still run **Aurum 2.3.0**, your node **stops at block 252,213** and will not see new transactions or balances on the chain miners have been extending since **22 November 2026**.

**2.5.0** follows that same chain from block **252,214** onward. It does **not** reset balances or start a second chain.

### What changed (from block 252,214)

- ASERT difficulty (aserti3-2d), anchored on the previous block  
- Stall protection after long gaps between blocks  
- 10-minute maximum future block time  
- Optional Bitcoin merge-mining (chain id `0x4143`); block reward stays **50 ACG**

Last block under old rules: `000000000000000003201e12f4eaa89f553825ffc084f8974398ab45f8dd0d94`  
First block under 2.5.0 rules: `5de0a8346f51a75b7bcc86a0834398ece207c5994a588d046efd477c71edbdde`

### Upgrade (nodes & pools)

1. Stop `aurumd` (keep your existing `wallet.dat` and datadir).  
2. Replace `aurumd`, `aurum-cli`, and `aurum-tx` with the 2.5.0 build.  
3. **Linux:** use the tarball with bundled `lib/` and set `LD_LIBRARY_PATH` to that folder before starting.  
4. Restart and confirm height advances past 252,213.

### Downloads

- **Release page:** https://github.com/SariKuHu/Aurum/releases/tag/v2.5.0  
- **Linux (x86_64):** `aurum-2.5.0-linux-x86_64.tar.gz`  
- **macOS (Apple Silicon):** `aurum-2.5.0-macos-arm64.tar.gz` (includes `aurum-qt`)  
- **Website:** https://aurumcrypto.gold  
- **Short upgrade note:** https://aurumcrypto.gold/aurum-2.5.0.txt  

Verify checksums with `SHA256SUMS` on the release page.

### Still catching up?

Official seeds after upgrade: `node01.aurumcrypto.gold`, `node03.aurumcrypto.gold`  
Explorer: https://blocks.aurumcrypto.gold  

### Not in this build

- Windows desktop installer (use Linux node or build from source)  
- Intel Mac GUI (Apple Silicon `aurum-qt` only in published tarballs)  
- Some legacy seeds (e.g. **node02**, **node04**) may still need operator upgrades — see operator runbook for infra status.

Questions: GitHub https://github.com/SariKuHu/Aurum/issues  

---

*Operators: see `contrib/OPERATOR-RUNBOOK-2.5.0.md` in the Aurum repository for VPS checklist (not for public channels).*