#!/bin/sh
# Report when the ACG tip is older than 30 minutes.
# Install as a systemd timer on the node that should be producing or relaying blocks.
set -u

CLI="${ACG_CLI:-aurum-cli}"
MAX_AGE="${ACG_TIP_MAX_AGE:-1800}"
LOG="${ACG_TIP_LOG:-/var/log/acg-tip-watch.log}"

height="$("$CLI" getblockcount 2>/dev/null)" || {
    logger -t acg-tip "aurum-cli getblockcount failed"
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) cli-failed" >> "$LOG"
    exit 1
}

hash="$("$CLI" getblockhash "$height" 2>/dev/null)" || exit 1
tip_time="$("$CLI" getblock "$hash" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["time"])')" || exit 1
now="$(date +%s)"
age=$((now - tip_time))

peers="$("$CLI" getpeerinfo 2>/dev/null | sed -n 's/.*"subver": "\([^"]*\)".*/\1/p' | sort | uniq -c | tr '\n' '; ')"

line="$(date -u +%Y-%m-%dT%H:%M:%SZ) height=$height age=${age}s peers=${peers}"
echo "$line" >> "$LOG"

if [ "$age" -gt "$MAX_AGE" ]; then
    logger -t acg-tip "tip is ${age}s old at height $height"
    exit 1
fi

logger -t acg-tip "tip height $height age ${age}s"
exit 0
