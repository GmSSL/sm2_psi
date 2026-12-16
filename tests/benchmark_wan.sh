#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077
dir=$(cd "$(dirname "$0")" && pwd)
psi=${1:-"$dir/../build/sm2_psi"}
gmssl=${GMSSL:-gmssl}
threads=${THREADS:-1}
n=${ITEMS:-1000000}
unique=${UNIQUE:-$n}
[[ $n =~ ^[1-9][0-9]*$ && $unique =~ ^[1-9][0-9]*$ ]]
((unique <= n && n <= 2147483647))
work_dir=$(mktemp -d)
s= r=
cleanup() {
	local rc=$?
	for pid in "$s" "$r"; do
		if [[ $pid ]]; then
			kill "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
		fi
	done
	if ((rc)); then tail -n 20 "$work_dir"/*.log >&2 || true; fi
	rm -rf "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
source "$dir/test_certs.sh"
cc -O2 -std=c99 -Wall -Wextra "$dir/sm2_psi_wan.c" -o "$work_dir/relay"
for side in server client; do
	first=0
	if [[ $side == client ]]; then first=$((unique/2)); fi
	awk -v a="$first" -v n="$n" -v u="$unique" 'BEGIN { for(i=0;i<n;i++) printf "%012d\n",a+(i%u) }' >"$work_dir/$side.csv"
done
awk -v u="$unique" '$1+0 < u' "$work_dir/client.csv" >"$work_dir/expected"
wait_port() {
	local port
	for ((i=0;i<300;i++)); do
		port=$(sed -n -e 's/^listen 127\.0\.0\.1://p' -e '/^[0-9][0-9]*$/p' "$1")
		if [[ $port ]]; then echo "$port"; return; fi
		kill -0 "$2" || return 1
		sleep .02
	done
	return 1
}
for rtt in ${RTTS:-0 20 50}; do
	for w in ${WINDOWS:-1 32}; do
		echo "items=$n unique=$unique threads=$threads rtt_ms=$rtt window=$w mbps=100"
		opts=(-ca "$work_dir/ca.pem" -column 0 -threads "$threads" -window "$w" -io_timeout 3600 -max_items "$n")
		: >"$work_dir/server.log"
		"$psi" server "${opts[@]}" -port 0 -key "$work_dir/server.key" -cert "$work_dir/server.pem" \
			-in "$work_dir/server.csv" 2>"$work_dir/server.log" &
		s=$!
		port=$(wait_port "$work_dir/server.log" "$s")
		: >"$work_dir/port"
		"$work_dir/relay" "$port" "$rtt" >"$work_dir/port" &
		r=$!
		port=$(wait_port "$work_dir/port" "$r")
		"$work_dir/relay" measure "$psi" client "${opts[@]}" -port "$port" -server_name localhost \
			-cert "$work_dir/client.pem" -key "$work_dir/client.key" -in "$work_dir/client.csv" \
			-format rows -out "$work_dir/result" 2>"$work_dir/client.log"
		wait "$s"
		s=
		wait "$r"
		r=
		cmp "$work_dir/expected" "$work_dir/result"
		grep -E '^psi_timing |^real ' "$work_dir/client.log"
		grep '^psi_timing ' "$work_dir/server.log" || true
		echo 'verified'
	done
done
