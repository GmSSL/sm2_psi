#!/usr/bin/env bash
set -euo pipefail

if [[ ${1:-} == -h || ${1:-} == --help || $# -gt 2 ]]; then
	printf 'Usage: %s [sm2_psi executable] [gmssl executable]\n' "$0" >&2
	[[ $# -le 2 ]]
	exit
fi

tests_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(dirname -- "$tests_dir")
psi=${1:-"$repo_dir/build/sm2_psi"}
gmssl=${2:-gmssl}

if ! command -v "$psi" >/dev/null; then
	printf 'Cannot find sm2_psi at %s. Build the project or pass its executable path.\n' "$psi" >&2
	exit 1
fi
if ! command -v "$gmssl" >/dev/null; then
	printf 'Cannot find GmSSL executable: %s\n' "$gmssl" >&2
	exit 1
fi

umask 077
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/sm2-psi-demo.XXXXXX")
server_pid=
cleanup() {
	if [[ -n "$server_pid" ]]; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
	fi
	rm -rf -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

source "$tests_dir/test_certs.sh"

# Port 0 lets the OS reserve a free port before the client starts.
: >"$work_dir/server.log"
"$psi" server -host 127.0.0.1 -port 0 \
	-ca "$work_dir/ca.pem" -cert "$work_dir/server.pem" -key "$work_dir/server.key" \
	-in "$tests_dir/server.csv" -header -column 1 >"$work_dir/server.log" 2>&1 &
server_pid=$!

port=
for ((attempt = 0; attempt < 50; attempt++)); do
	port=$(sed -n 's/^listen 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' "$work_dir/server.log")
	if [[ -n "$port" ]] || ! kill -0 "$server_pid" 2>/dev/null; then
		break
	fi
	sleep 0.1
done
if [[ -z "$port" ]]; then
	printf 'The PSI server failed to start listening.\n' >&2
	cat "$work_dir/server.log" >&2
	exit 1
fi

if ! "$psi" client -host 127.0.0.1 -port "$port" -server_name localhost \
	-ca "$work_dir/ca.pem" -cert "$work_dir/client.pem" -key "$work_dir/client.key" \
	-in "$tests_dir/client.csv" -header -column 2 -format rows -out - >"$work_dir/result.csv"; then
	cat "$work_dir/server.log" >&2
	exit 1
fi
if ! wait "$server_pid"; then
	server_pid=
	cat "$work_dir/server.log" >&2
	exit 1
fi
server_pid=

# Forward any benchmark report without the listener readiness message.
sed -n '/^psi_timing /p' "$work_dir/server.log" >&2

cat >"$work_dir/expected.csv" <<'EOF'
record_id,customer_id,amount,channel
2001,1004,260,Mobile
2003,1002,480,Branch
EOF
diff -u "$work_dir/expected.csv" "$work_dir/result.csv" >&2
cat "$work_dir/result.csv"
