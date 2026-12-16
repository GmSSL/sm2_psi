#!/usr/bin/env bash
# Usage: tests/compatibility.sh current-binary legacy-binary [gmssl]
set -euo pipefail
umask 077
new=${1:?missing current binary}
old=${2:?missing legacy binary}
gmssl=${3:-gmssl}
dir=$(cd "$(dirname "$0")" && pwd)
work_dir=$(mktemp -d)
pid=
cleanup() {
	local rc=$?
	if [[ $pid ]]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	if ((rc)); then tail -n 20 "$work_dir"/*.log >&2 || true; fi
	rm -rf "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
source "$dir/test_certs.sh"
awk 'BEGIN {for(i=0;i<1100;i++) print i; print 501}' >"$work_dir/s"
awk 'BEGIN {for(i=500;i<1700;i++) print i; print 501}' >"$work_dir/c"
awk '$1 < 1100' "$work_dir/c" >"$work_dir/expected"

pair() {
	local server=$1 client=$2 strict=$3 port sr=0 cr=0
	local common=(-ca "$work_dir/ca.pem" -column 0 -verbose)
	local so=() co=()
	if [[ $server == "$new" ]]; then
		so+=(-window 32 -io_timeout 20)
		if ((strict)); then so+=(-strict_normalize); fi
	else
		co+=(-window 32 -io_timeout 20)
		if ((strict)); then co+=(-strict_normalize); fi
	fi
	: >"$work_dir/server.log"
	"$server" server "${common[@]}" ${so[@]+"${so[@]}"} -port 0 -cert "$work_dir/server.pem" \
		-key "$work_dir/server.key" -in "$work_dir/s" >"$work_dir/no_output" 2>"$work_dir/server.log" &
	pid=$!
	for ((i=0;i<100;i++)); do
		port=$(sed -n 's/^listen 127\.0\.0\.1://p' "$work_dir/server.log")
		[[ $port ]] && break
		kill -0 "$pid"
		sleep .05
	done
	[[ $port ]]
	"$client" client "${common[@]}" ${co[@]+"${co[@]}"} -port "$port" -cert "$work_dir/client.pem" \
		-key "$work_dir/client.key" -server_name localhost -in "$work_dir/c" -format rows \
		>"$work_dir/actual" 2>"$work_dir/client.log" || cr=$?
	wait "$pid" || sr=$?
	pid=
	[[ ! -s $work_dir/no_output ]]
	if ((strict)); then
		[[ $cr != 0 && $sr != 0 && ! -s $work_dir/actual ]]
		grep -q 'Incompatible PSI normalization' "$work_dir/client.log" "$work_dir/server.log"
	else
		[[ $cr == 0 && $sr == 0 ]]
		grep -q 'window = 1$' "$work_dir/client.log" "$work_dir/server.log"
		cmp "$work_dir/expected" "$work_dir/actual"
	fi
	echo "PASS server=$server client=$client strict=$strict"
}
for strict in 0 1; do
	pair "$new" "$old" "$strict"
	pair "$old" "$new" "$strict"
done
