# Shared by psi_demo.sh and tls_test.sh. The caller provides a private work_dir and gmssl.
gmssl_run() {
	if ! "$gmssl" "$@" >"$work_dir/gmssl.log" 2>&1; then
		printf 'GmSSL %s failed.\n' "$1" >&2
		cat "$work_dir/gmssl.log" >&2
		return 1
	fi
}

# The password protects test keys created only inside this temporary directory.
export SM2_PSI_KEY_PASSWORD=sm2-psi-demo
for party in ca server client; do
	gmssl_run sm2keygen -pass "$SM2_PSI_KEY_PASSWORD" -out "$work_dir/$party.key"
done
gmssl_run certgen -CN 'SM2 PSI Demo CA' -days 2 -ca -key_usage keyCertSign \
	-key "$work_dir/ca.key" -pass "$SM2_PSI_KEY_PASSWORD" -out "$work_dir/ca.pem"
gmssl_run reqgen -CN localhost -key "$work_dir/server.key" \
	-pass "$SM2_PSI_KEY_PASSWORD" -out "$work_dir/server.csr"
gmssl_run reqgen -CN psi-client -key "$work_dir/client.key" \
	-pass "$SM2_PSI_KEY_PASSWORD" -out "$work_dir/client.csr"
gmssl_run reqsign -in "$work_dir/server.csr" -days 2 -cacert "$work_dir/ca.pem" \
	-key "$work_dir/ca.key" -pass "$SM2_PSI_KEY_PASSWORD" -key_usage digitalSignature \
	-ext_key_usage serverAuth -subject_dns_name localhost -out "$work_dir/server.pem"
gmssl_run reqsign -in "$work_dir/client.csr" -days 2 -cacert "$work_dir/ca.pem" \
	-key "$work_dir/ca.key" -pass "$SM2_PSI_KEY_PASSWORD" -key_usage digitalSignature \
	-ext_key_usage clientAuth -out "$work_dir/client.pem"
