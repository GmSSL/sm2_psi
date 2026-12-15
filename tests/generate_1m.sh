#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
dir=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "$dir/.generate_1m.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
for side in server client; do
	start=1000000
	if [[ $side == client ]]; then start=1500000; fi
	awk -v start="$start" 'BEGIN {
		for (i = 0; i < 1000000; i++) printf "%d\n", start + i
	}' > "$tmp/${side}_1m.csv"
done
mv "$tmp/server_1m.csv" "$tmp/client_1m.csv" "$dir/"
