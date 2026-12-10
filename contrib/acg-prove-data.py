#!/usr/bin/env python3
"""Download live ACG headers and write vectors for src/acg-prove."""

import json
import struct
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

BASE = "https://acg-explorer.shears.co.uk"
ANCHOR = 252210


def get(url):
    with urllib.request.urlopen(url, timeout=40) as resp:
        return resp.read()


def get_json(url):
    return json.loads(get(url))


def header_bytes(block):
    prev = block.get("previousblockhash") or block["prev"]
    merkle = block.get("merkleroot") or block["merkle"]
    return (
        struct.pack("<i", int(block["version"]))
        + bytes.fromhex(prev)[::-1]
        + bytes.fromhex(merkle)[::-1]
        + struct.pack("<III", int(block["time"]), int(block["bits"], 16), int(block["nonce"]))
    )


def compact_size(n):
    if n < 253:
        return bytes([n])
    if n < 65536:
        return b"\xfd" + struct.pack("<H", n)
    raise ValueError(n)


def auxpow_bytes(aux):
    merkle = aux["merklebranch"]
    chain = aux["chainmerklebranch"]
    out = bytes.fromhex(aux["tx"]["hex"])
    out += b"\x00" * 32
    out += compact_size(len(merkle))
    for item in merkle:
        out += bytes.fromhex(item)[::-1]
    out += struct.pack("<i", 0)
    out += compact_size(len(chain))
    for item in chain:
        out += bytes.fromhex(item)[::-1]
    out += struct.pack("<i", int(aux["chainindex"]))
    out += bytes.fromhex(aux["parentblock"])
    return out


def fetch_height(height):
    block_hash = get(BASE + "/api/getblockhash?index=%d" % height).decode().strip().strip('"')
    block = get_json(BASE + "/api/getblock?hash=" + block_hash)
    return {
        "height": int(block["height"]),
        "hash": block["hash"],
        "version": int(block["version"]),
        "prev": block["previousblockhash"],
        "merkle": block["merkleroot"],
        "time": int(block["time"]),
        "bits": block["bits"],
        "nonce": int(block["nonce"]),
        "chainwork": block["chainwork"],
        "versionHex": block.get("versionHex", ""),
    }


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/acg_vectors.txt"
    tip = int(get(BASE + "/api/getblockcount"))
    print("tip", tip, flush=True)
    heights = list(range(ANCHOR, tip + 1))
    rows = {}
    workers = 24
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(fetch_height, h): h for h in heights}
        done = 0
        for fut in as_completed(futures):
            row = fut.result()
            rows[row["height"]] = row
            done += 1
            if done % 250 == 0:
                print("fetched", done, flush=True)
    print("fetched", len(rows), flush=True)

    activation = get_json(BASE + "/api/getblock?hash=" + rows[252214]["hash"])
    txid = activation["tx"][0]
    txhex = get(BASE + "/api/getrawtransaction?txid=%s&decrypt=0" % txid).decode().strip().strip('"')
    raw = header_bytes(activation) + auxpow_bytes(activation["auxpow"]) + compact_size(1) + bytes.fromhex(txhex)
    print("block 252214 bytes", len(raw), "explorer size", activation["size"], flush=True)

    rejected = bytearray(raw)
    rejected[72:76] = struct.pack("<I", 0x185D2D91)

    with open(out_path, "w") as out:
        for height in range(ANCHOR, tip + 1):
            row = rows[height]
            hdr = header_bytes(row)
            out.write("HEADER %d %s %s %s %s\n" % (
                height, hdr.hex(), row["hash"], row["bits"], row["chainwork"]))
        out.write("BLOCK %s\n" % raw.hex())
        out.write("REJECTBITS %s\n" % rejected.hex())
    print("wrote", out_path, flush=True)
    versions = {}
    for row in rows.values():
        versions[row["versionHex"]] = versions.get(row["versionHex"], 0) + 1
    print("versions", versions, flush=True)


if __name__ == "__main__":
    main()
