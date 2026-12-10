# Aurum Crypto Gold 2.5.0

Official nodes, explorers, and wallets must update. Aurum 2.3.0 stops at block 252,213 and cannot follow the chain miners have been extending since 22 November 2026.

2.5.0 is consensus-compatible with that chain. It does not start a second chain and it does not change balances from block 252,213 backward.

From block 252,214:

- Difficulty uses aserti3-2d anchored on the previous block (half-life 2 hours, 10-minute spacing). The adjustment uses the previous block's solve time, so one slow block does not leave a long run of cheap blocks behind it.
- If a block takes 1 hour plus at least one 15-minute step, that same target doubles once per completed 15 minutes. Difficulty does not fall below 100,000.
- Block timestamps may be at most 10 minutes in the future.
- Blocks may be solo-mined, or merge-mined with Bitcoin under chain id 0x4143. The reward stays 50 ACG.

Block 252,213 is unchanged: `000000000000000003201e12f4eaa89f553825ffc084f8974398ab45f8dd0d94`.

The first block under the new rules is `5de0a8346f51a75b7bcc86a0834398ece207c5994a588d046efd477c71edbdde`.

Upgrade a node by stopping `aurumd`, keeping `wallet.dat`, and replacing `aurumd`, `aurum-cli`, and `aurum-tx`. No genesis resync is required. The Linux build is for Ubuntu 18.04 and newer. Keep the bundled libraries beside it and set `LD_LIBRARY_PATH` to that directory before starting. Pools and explorers still running 2.3.0, including any pool still reporting block 252,213, need the same daemon before they will see new blocks.
