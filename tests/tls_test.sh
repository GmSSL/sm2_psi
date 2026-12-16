#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
psi=$1 gmssl=$2 test_bin=$3 transport=$4 openmp=$5
tests_dir=$(cd "$(dirname "$0")" && pwd)
umask 077
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/sm2-psi-test.XXXXXX")
server_pid=
cleanup() {
	local status=$?
	if [[ -n $server_pid ]]; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
	fi
	if (( status )); then
		tail -n 30 server.log client.log >&2 || true
	fi
	rm -rf "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
source "$tests_dir/test_certs.sh"
cd "$work_dir"

# Optional settings are scoped to each call, e.g. header=0 pair s.csv c.csv.
pair() {
	local server=$1 client=$2 mode=${3:-rows} sc=${sc:-1} cc=${cc:-1}
	local header=${header:-1} name=${name:-localhost} rc=0 sr=0 port fmt
	local opts=(-ca ca.pem -verbose -io_timeout 30 -session_timeout 120)
	echo "$transport $server $client $mode" >&2
	if [[ $transport == socketpair ]]; then
		case $mode in rows) fmt=0;; index) fmt=1;; key) fmt=2;; esac
		"$test_bin" socketpair "$server" "$client" "$header" "$sc" "$cc" "$fmt" "$name" \
			>actual 2>client.log || rc=$?
		[[ $rc == "$((2 * ${reject:-0}))" ]]
	else
		if (( header )); then opts+=(-header); fi
		if [[ -n ${limit_arg:-} ]]; then opts+=("$limit_arg" "$limit_value"); fi
		: >server.log
		"$psi" server -window "${sw:-32}" "${opts[@]}" -normalize "${sn:-${norm:-none}}" -strict_normalize -port 0 -cert server.pem -key server.key \
			-in "$server" -column "$sc" -threads "${st:-1}" >server.out 2>server.log &
		server_pid=$!
		for ((i=0; i<100; i++)); do
			port=$(sed -n 's/^listen 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' server.log)
			[[ -n $port ]] && break
			kill -0 "$server_pid" 2>/dev/null || break
			sleep 0.05
		done
		[[ -n $port ]]
		"$psi" client -window "${cw:-32}" -connect_timeout 5 "${opts[@]}" -normalize "${norm:-none}" -strict_normalize -port "$port" -server_name "$name" -cert client.pem \
			-key client.key -in "$client" -column "$cc" -threads "${ct:-1}" \
			-format "$mode" >actual 2>client.log || rc=$?
		wait "$server_pid" || sr=$?
		server_pid=
		[[ $rc == "$sr" && $rc == "${reject:-0}" ]]
	fi
	[[ ! -s server.out ]]
	if [[ ${reject:-0} != 0 ]]; then
		[[ ! -s actual ]]
		return
	fi
	grep -qF 'bit_length_after_truncated = 128' client.log
	for log in client.log server.log; do
		grep -qF 'PSI exchange mode = bidirectional' "$log"
	done
	if grep -qF 'send EcdhPsiCipherBatch { type = dual.enc' client.log; then exit 1; fi
}

expect() {
	printf '%b' "$1" >expected
	diff -u expected actual
}

printf 'id,value\r\n"comma,key",server\r\n"line\r\nbreak",server\r\n"",server\r\n"quote""id",server\r\n' >s
printf 'id,value\r\n"comma,key",first\r\nno,exclude\r\n"line\r\nbreak","quoted, payload"\r\n"",empty-key\r\n"comma,key",duplicate\r\n"quote""id",last' >c
pair s c
expect 'id,value\n"comma,key",first\n"line\r\nbreak","quoted, payload"\n"",empty-key\n"comma,key",duplicate\n"quote""id",last\n'
pair s c key
expect 'key,matched\n"comma,key",true\nno,false\n"line\r\nbreak",true\n,true\n"comma,key",true\n"quote""id",true\n'
printf 'ignore,id\r\nx,"a,b"\r\ny,"line\r\nbreak"\r\nz,\r\n' >cols
printf 'label,details,id\r\nmiss,data,x\r\nrow,"extra,note","a,b"\r\nrow2,data,"line\r\nbreak"\r\nempty,data,' >input
sc=2 cc=3 pair cols - <input
expect 'label,details,id\nrow,"extra,note","a,b"\nrow2,data,"line\r\nbreak"\nempty,data,\n'
printf 'label,details,id\nmissing,column\n' >input
reject=1 sc=2 cc=3 pair cols - <input
grep -Eq 'sm2_psi_csv[.]c:[0-9]+:sm2_psi_read_csv_row' client.log
long=$(awk 'BEGIN {for(i=0;i<1000;i++) printf "value"}')
printf 'a,b"c\r\n\r\n%s' "$long" >lines
printf 'a,b"not-it\na,b"c\n\n%s' "$long" >input
header=0 sc=0 cc=0 pair lines - <input
expect "a,b\"c\n\n$long\n"

cc=2 pair "$tests_dir/server.csv" "$tests_dir/client.csv"
expect 'record_id,customer_id,amount,channel\n2001,1004,260,Mobile\n2003,1002,480,Branch\n'
cp actual sample
awk 'BEGIN {for(i=300;i<1500;i++) print i}' >many_s
awk 'BEGIN {for(i=0;i<1300;i++) print i}' >many_c
header=0 pair many_s many_c index
grep -qF 'batch_index = 2' client.log
grep -qF 'window = 32' client.log
awk '/send EcdhPsiCipherBatch .*type = enc, batch_index = 1/ {got=1}
     /recv EcdhPsiCipherBatch .*type = enc, batch_index = 0/ {ok=got; exit}
     END {exit !ok}' client.log
awk 'BEGIN {print "index,matched"; for(i=0;i<1300;i++) print i "," (i>=300?"true":"false")}' >many_expected
diff -u many_expected actual
if [[ $transport == tcp ]]; then
	for n in 1 2 64; do
		sw=$n cw=64 header=0 pair many_s many_c index
		grep -q "window = $n$" client.log
		diff -u many_expected actual
	done
	sw=32 cw=2 header=0 pair many_s many_c index
	grep -q 'window = 2$' server.log
	if grep -q 'PSI sliding = 1' client.log; then
		awk '/recv EcdhPsiCipherBatch .*type = enc, batch_index = 0/ {first=1}
		     /recv EcdhPsiCipherBatch .*type = enc, batch_index = 1/ {second=1}
		     /send EcdhPsiCipherBatch .*type = enc, batch_index = 2/ {ok=first && !second}
		     END {exit !ok}' client.log
	fi
	diff -u many_expected actual
	for n in 0 65 -1 abc; do
		if "$psi" client -window "$n" 2>client.log; then exit 1; fi
	done
fi
threads=1
if [[ $openmp == 1 && $transport == tcp ]]; then
	threads=2
	header=0 st=2 ct=3 pair many_s many_c index
	diff -u many_expected actual
	cc=2 ct=3 pair "$tests_dir/server.csv" "$tests_dir/client.csv"
	diff -u sample actual
fi
printf '1000\n1400\n' >few
header=0 pair many_s few
expect '1000\n1400\n'
header=0 pair few many_c
expect '1000\n'
: >empty
header=0 pair empty many_c index
sed 's/,true$/,false/' many_expected >expected
diff -u expected actual
header=0 pair many_s empty
expect ''
header=0 pair empty empty
expect ''
reject=1 name=wrong.invalid pair s c
printf '"unterminated' >malformed
reject=1 header=0 pair many_s malformed

if [[ $transport == socketpair ]]; then
	header=0 pair batch batch
	header=0 pair normalized-batch normalized-batch
else
	# Exact limits, including duplicate raw rows across input batch boundaries.
	printf 'x\nx\n' >twice
	printf 'x\n' >once
	header=0 limit_arg=-max_items limit_value=2 pair twice twice
	expect 'x\nx\n'
	grep -q 'send EcdhPsiCipherBatch .*type = enc, .*count = 1,' client.log
	grep -q 'send EcdhPsiCipherBatch .*type = enc, .*count = 1,' server.log
	header=0 reject=1 limit_arg=-max_items limit_value=1 pair twice twice
	printf 'x\r\n' >crlf
	header=0 sc=0 cc=0 limit_arg=-max_input limit_value=1 pair crlf crlf
	expect 'x\n'
	header=0 reject=1 limit_arg=-max_input limit_value=1 pair twice twice
	header=0 reject=1 limit_arg=-max_row limit_value=2 pair few few
	header=0 reject=1 limit_arg=-max_key limit_value=2 pair few few
	header=0 reject=1 limit_arg=-max_table limit_value=100 pair once once
	header=0 reject=1 limit_arg=-max_temp limit_value=48 pair once once index
	header=0 limit_arg=-max_temp limit_value=49 pair once twice index
	expect 'index,matched\n0,true\n1,true\n'
	awk 'BEGIN { for (i=0;i<1100;i++) print i%3 }' >duplicates
	header=0 pair duplicates duplicates
	diff -u duplicates actual
	printf 'id\n" ACME Corp "\nother\n' >names
	printf 'label,id\nkeep," acme CORP "\nmiss,ACMECORP\n' >input
	cc=2 norm=lower ct=$threads pair names - <input
	expect 'label,id\nkeep," acme CORP "\n'
	cc=2 norm=lower pair names - key <input
	expect 'key,matched\n acme CORP ,true\nACMECORP,false\n'
	printf ' \ta B\t\n' >spaces
	printf 'a B \nA B\naB\n' >input
	header=0 sc=0 cc=0 norm=trim pair spaces - <input
	expect 'a B \n'
	printf '1\n0\n-2\n' >numbers
	printf ' +0001\n1\n-000\n-02\n2\n' >input
	reject=1 header=0 sc=0 cc=0 sn=none norm=number pair numbers - <input
	grep -q 'Incompatible PSI normalization' server.log
	header=0 sc=0 cc=0 norm=number pair numbers - <input
	expect ' +0001\n1\n-000\n-02\n'
	reject=1 header=0 sc=0 cc=0 norm=number pair numbers - <<<1.5
	grep -Eq 'sm2_psi_normalize[.]c:[0-9]+:sm2_psi_normalize_batch' client.log
	if "$psi" client -normalize unknown 2>client.log; then exit 1; fi
	grep -qF 'Invalid -normalize mode' client.log
fi
