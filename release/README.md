# Aurum Crypto Gold 2.5.0 release artifacts

Official consensus-compatible build from the SariKuHu/Aurum 2.3.0 tree with 2.5.0 rules from block 252214.

| Artifact | Platform | Contents |
|----------|----------|----------|
| `linux-glibc2.27/` | Ubuntu 18.04+ x86_64 | `aurumd`, `aurum-cli`, `aurum-tx`, bundled `lib/` |
| `macos-arm64/` | Apple Silicon macOS | `aurum-qt`, `aurumd`, `aurum-cli`, `aurum-tx` |
| `AURUM-2.5.0.txt` | — | Upgrade note (same as `doc/acg-2.5.0.md`) |

Linux usage:

```bash
export LD_LIBRARY_PATH=/path/to/lib
./aurumd -daemon
```

**`aurum-qt`** (Apple silicon) is included in `macos-arm64/`. Intel Mac and Windows GUI builds are not in this drop—use Linux/macOS daemons or build from source. Existing `wallet.dat` and datadir through block 252213 remain valid—no genesis resync.

After upgrading, use the public DNS seeds in your `aurum.conf` and confirm your node passes block 252,213.