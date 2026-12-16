/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <gmssl/error.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sm2_psi/sm2_psi.h>

static void sm2_psi_usage(FILE *out)
{
	fputs(
		"usage: sm2_psi server|client -port num -ca pem -cert pem -key pem -in file [options]\n"
		"\n"
		"Options\n"
		"\n"
		"    -host str                 Server address, default 127.0.0.1\n"
		"    -port num                 Server port, use 0 on the server to select a free port\n"
		"    -ca pem                   Trusted CA certificate in PEM format\n"
		"    -cert pem                 Local certificate chain in PEM format\n"
		"    -key pem                  Encrypted SM2 private key in PEM format\n"
		"    -pass str                 Private key password, default SM2_PSI_KEY_PASSWORD\n"
		"    -in file                  Input CSV or text file, use - for stdin\n"
		"    -header                   Skip the first input record and retain the client header in rows mode\n"
		"    -column num               Match column, starting at 1 (default). Use 0 for whole text lines\n"
		"    -strict_normalize         Require peer confirmation of the key rule\n"
		"    -normalize str            Key normalization, use the same mode on both sides\n"
		"                                  none      Exact match (default)\n"
		"                                  trim      Trim ASCII whitespace\n"
		"                                  lower     Trim and lowercase ASCII letters\n"
		"                                  number    Normalize signed decimal integers\n"
		"    -window n                 Batches per window, 1..64, default 32\n"
		"    -max_items n              Maximum rows per side, default 16000000\n"
		"    -max_key n                Maximum bytes per key, before and after normalization\n"
		"    -max_row n                Maximum bytes per input record\n"
		"    -max_input n              Maximum total record bytes\n"
		"    -max_temp n               Maximum temporary file bytes\n"
		"    -max_table n              Maximum hash table bytes including rehash\n"
		"    -connect_timeout sec      TCP connect timeout (client only)\n"
		"    -io_timeout sec           Timeout per TLS operation\n"
		"    -session_timeout sec      Total session limit after TCP connection\n"
		"    -threads num              Computation threads, default 1. Multiple threads require OpenMP\n"
		"    -verbose                  Print diagnostic messages to stderr\n"
		"    -help                     Print this help message\n"
		"\n"
		"Client options\n"
		"\n"
		"    -server_name str          Expected server DNS name, default host\n"
		"    -out file                 Output file, use - for stdout (default)\n"
		"    -format str               Output format\n"
		"                                  rows      Matching input rows (default)\n"
		"                                  index     Zero-based row indexes and match flags\n"
		"                                  key       Original keys and match flags\n"
		"\n"
		"Examples\n"
		"\n"
		"    gmssl sm2keygen -pass demo1234 -out ca.key >/dev/null\n"
		"    gmssl certgen -CN DemoCA -days 2 -ca -key_usage keyCertSign \\\n"
		"        -key ca.key -pass demo1234 -out ca.pem\n"
		"\n"
		"    gmssl sm2keygen -pass demo1234 -out server.key >/dev/null\n"
		"    gmssl reqgen -CN localhost -key server.key -pass demo1234 -out server.csr\n"
		"    gmssl reqsign -in server.csr -days 2 -cacert ca.pem -key ca.key -pass demo1234 \\\n"
		"        -key_usage digitalSignature -ext_key_usage serverAuth -subject_dns_name localhost -out server.pem\n"
		"\n"
		"    gmssl sm2keygen -pass demo1234 -out client.key >/dev/null\n"
		"    gmssl reqgen -CN client -key client.key -pass demo1234 -out client.csr\n"
		"    gmssl reqsign -in client.csr -days 2 -cacert ca.pem -key ca.key -pass demo1234 \\\n"
		"        -key_usage digitalSignature -ext_key_usage clientAuth -out client.pem\n"
		"\n"
		"    printf 'id,city\\n1001,Beijing\\n1002,Shanghai\\n' > server.csv\n"
		"    printf 'name,id\\nAlice,1002\\nBob,1003\\nCarol,1001\\n' > client.csv\n"
		"\n"
		"Server (terminal 1)\n"
		"\n"
		"    sm2_psi server -port 9443 -ca ca.pem -cert server.pem -key server.key -pass demo1234 \\\n"
		"        -in server.csv -header -column 1\n"
		"\n"
		"Client (terminal 2, same directory)\n"
		"\n"
		"    sm2_psi client -port 9443 -server_name localhost -ca ca.pem -cert client.pem -key client.key \\\n"
		"        -pass demo1234 -in client.csv -header -column 2 -format rows -out -\n"
		"\n"
		"Client output\n"
		"\n"
		"    name,id\n"
		"    Alice,1002\n"
		"    Carol,1001\n"
		"\n", out);
}

#ifdef SM2_PSI_ENABLE_TIMING
static void sm2_psi_report_timing(const SM2_PSI_CTX *ctx, int client)
{
	SM2_PSI_TIMING t;
	if (sm2_psi_get_timing(ctx, &t) != 1) {
		return;
	}
	fprintf(stderr, "psi_timing role=%s local_items=%" PRIu64 " peer_items=%" PRIu64
		" matched_items=%" PRIu64 " sent_frames=%" PRIu64 " received_frames=%" PRIu64
		" sent_bytes=%" PRIu64 " received_bytes=%" PRIu64
		" tls_handshake_ns=%" PRIu64 " input_ns=%" PRIu64
		" hash_to_point_ns=%" PRIu64 " first_blind_ns=%" PRIu64
		" first_scalar_mul_ns=%" PRIu64 " second_scalar_mul_ns=%" PRIu64
		" run_ns=%" PRIu64 " psi_handshake_ns=%" PRIu64
		" tls_send_ns=%" PRIu64 " tls_recv_ns=%" PRIu64
		" second_blind_ns=%" PRIu64 " table_build_ns=%" PRIu64 " match_ns=%" PRIu64
		" tls_shutdown_ns=%" PRIu64 " output_ns=%" PRIu64
		" prepare_set_ns=%" PRIu64 " first_phase_ns=%" PRIu64 " unique_items=%" PRIu64
		" temp_bytes=%" PRIu64 " window=%u sliding=%d\n",
		client ? "client" : "server", t.local_items, t.peer_items, t.matched_items,
		t.sent_frames, t.received_frames, t.sent_bytes, t.received_bytes,
		t.tls_handshake_ns, t.input_ns, t.hash_to_point_ns, t.first_blind_ns,
		t.first_scalar_mul_ns, t.second_scalar_mul_ns,
		t.run_ns, t.psi_handshake_ns, t.tls_send_ns, t.tls_recv_ns,
		t.second_blind_ns, t.table_build_ns, t.match_ns, t.tls_shutdown_ns, t.output_ns,
		t.prepare_set_ns, t.first_phase_ns, t.unique_items, t.temp_bytes, t.window, t.sliding);
}
#endif

int main(int argc, char **argv)
{
	SM2_PSI_CONFIG cfg = {0};
	SM2_PSI_SERVER server = {0};
	SM2_PSI_CTX ctx = {0};
	SM2_PSI_CSV_FORMAT format = SM2_PSI_CSV_ROWS;
	SM2_PSI_NORMALIZER normalize = NULL;
	const char *input = NULL;
	const char *output = "-";
	FILE *in = NULL;
	FILE *out = NULL;
	size_t column = 1;
	int client, header = 0, port_set = 0, status = EXIT_FAILURE;
	int threads = 1;

	if (argc == 2 && (!strcmp(argv[1], "-help") || !strcmp(argv[1], "--help"))) {
		sm2_psi_usage(stdout);
		return EXIT_SUCCESS;
	}
	if (argc < 2 || (strcmp(argv[1], "client") && strcmp(argv[1], "server"))) {
		error_print();
		sm2_psi_usage(stderr);
		return EXIT_FAILURE;
	}
	client = strcmp(argv[1], "client") == 0;
	cfg.host = "127.0.0.1";
	cfg.key_password = getenv("SM2_PSI_KEY_PASSWORD");
	for (int i = 2; i < argc; i++) {
		const char *opt = argv[i];
		const char *arg;
		if (!strcmp(opt, "-strict_normalize")) {
			cfg.strict_normalize = 1;
			continue;
		}
		if (!strcmp(opt, "-verbose")) {
			cfg.verbose = 1;
			continue;
		}
		if (!strcmp(opt, "-header")) {
			header = 1;
			continue;
		}
		if (++i == argc) {
			error_print();
			sm2_psi_usage(stderr);
			return EXIT_FAILURE;
		}
		arg = argv[i];
		if (!strcmp(opt, "-host")) {
			cfg.host = arg;
		} else if (!strcmp(opt, "-port")) {
			char *end;
			long port;
			errno = 0;
			port = strtol(arg, &end, 10);
			if (errno || end == arg || *end || port < client || port > 65535) {
				error_print();
				sm2_psi_usage(stderr);
				return EXIT_FAILURE;
			}
			cfg.port = (int)port;
			port_set = 1;
		} else if (!strcmp(opt, "-ca")) {
			cfg.ca_cert_file = arg;
		} else if (!strcmp(opt, "-cert")) {
			cfg.cert_file = arg;
		} else if (!strcmp(opt, "-key")) {
			cfg.key_file = arg;
		} else if (!strcmp(opt, "-pass")) {
			cfg.key_password = arg;
		} else if (!strcmp(opt, "-in")) {
			input = arg;
		} else if (!strcmp(opt, "-column")) {
			char *end;
			uintmax_t value;
			errno = 0;
			value = strtoumax(arg, &end, 10);
			if (errno || arg[0] < '0' || arg[0] > '9' || *end || value > SIZE_MAX) {
				fprintf(stderr, "Invalid -column value: %s\n", arg);
				error_print();
				sm2_psi_usage(stderr);
				return EXIT_FAILURE;
			}
			column = (size_t)value;
		} else if (!strcmp(opt, "-normalize")) {
			if (!strcmp(arg, "none")) {
				normalize = NULL;
			} else if (!strcmp(arg, "trim")) {
				normalize = sm2_psi_normalize_trim;
			} else if (!strcmp(arg, "lower")) {
				normalize = sm2_psi_normalize_lower;
			} else if (!strcmp(arg, "number")) {
				normalize = sm2_psi_normalize_number;
			} else {
				fprintf(stderr, "Invalid -normalize mode: %s\n", arg);
				error_print();
				sm2_psi_usage(stderr);
				return EXIT_FAILURE;
			}
		} else if (!strncmp(opt, "-max_", 5)) {
			char *end;
			errno = 0;
			uintmax_t n = strtoumax(arg, &end, 10);
			if (errno || *arg < '0' || *arg > '9' || *end || !n || n > UINT64_MAX) {
				error_print();
				return EXIT_FAILURE;
			}
			if (!strcmp(opt, "-max_items") && n <= INT32_MAX) cfg.max_items = (size_t)n;
			else if (!strcmp(opt, "-max_key") && n <= SIZE_MAX) cfg.limits.key_bytes = (size_t)n;
			else if (!strcmp(opt, "-max_row") && n <= SIZE_MAX) cfg.limits.row_bytes = (size_t)n;
			else if (!strcmp(opt, "-max_input")) cfg.limits.input_bytes = n;
			else if (!strcmp(opt, "-max_temp")) cfg.limits.temp_bytes = n;
			else if (!strcmp(opt, "-max_table")) cfg.limits.table_bytes = n;
			else {
				error_print();
				return EXIT_FAILURE;
			}
		} else if (!strcmp(opt, "-window") || !strcmp(opt, "-threads") || !strcmp(opt, "-io_timeout") || !strcmp(opt, "-session_timeout")
			|| (client && !strcmp(opt, "-connect_timeout"))) {
			char *end;
			long value;
			errno = 0;
			value = strtol(arg, &end, 10);
			if (errno || arg[0] < '0' || arg[0] > '9' || *end || value < 1 || value > INT_MAX) {
				fprintf(stderr, "Invalid %s value: %s\n", opt, arg);
				error_print();
				sm2_psi_usage(stderr);
				return EXIT_FAILURE;
			}
			if (!strcmp(opt, "-window")) {
				if (value > 64) {
					error_print();
					return EXIT_FAILURE;
				}
				cfg.window = (unsigned)value;
			} else if (!strcmp(opt, "-io_timeout")) cfg.io_timeout = (unsigned)value;
			else if (!strcmp(opt, "-connect_timeout")) cfg.connect_timeout = (unsigned)value;
			else if (!strcmp(opt, "-session_timeout")) cfg.session_timeout = (unsigned)value;
			else threads = (int)value;
		} else if (client && !strcmp(opt, "-server_name")) {
			cfg.server_name = arg;
		} else if (client && !strcmp(opt, "-out")) {
			output = arg;
		} else if (client && !strcmp(opt, "-format")) {
			if (!strcmp(arg, "rows")) {
				format = SM2_PSI_CSV_ROWS;
			} else if (!strcmp(arg, "index")) {
				format = SM2_PSI_CSV_INDEX;
			} else if (!strcmp(arg, "key")) {
				format = SM2_PSI_CSV_KEY;
			} else {
				error_print();
				sm2_psi_usage(stderr);
				return EXIT_FAILURE;
			}
		} else {
			error_print();
			sm2_psi_usage(stderr);
			return EXIT_FAILURE;
		}
	}
	if (!port_set || !input || !cfg.ca_cert_file || !cfg.cert_file || !cfg.key_file || !cfg.key_password) {
		error_print();
		sm2_psi_usage(stderr);
		return EXIT_FAILURE;
	}
#ifndef SM2_PSI_ENABLE_OPENMP
	if (threads > 1) {
		fputs("-threads > 1 requires a build with SM2_PSI_ENABLE_OPENMP.\n", stderr);
		error_print();
		return EXIT_FAILURE;
	}
#endif
#ifdef SIGPIPE
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
		perror("SIGPIPE");
		error_print();
		return EXIT_FAILURE;
	}
#endif
	in = strcmp(input, "-") ? fopen(input, "rb") : stdin;
	if (!in) {
		perror(input);
		error_print();
		goto end;
	}
	if (client) {
		if (sm2_psi_client_connect(&ctx, &cfg) != 1) {
			error_print();
			goto end;
		}
	} else {
		if (sm2_psi_server_init(&server, &cfg) != 1) {
			error_print();
			goto end;
		}
		if (!cfg.port || cfg.verbose) {
			int port = sm2_psi_server_port(&server);
			if (port < 0) {
				error_print();
				goto end;
			}
			if (fprintf(stderr, "listen %s:%d\n", cfg.host, port) < 0) {
				error_print();
				goto end;
			}
			if (fflush(stderr) != 0) {
				error_print();
				goto end;
			}
		}
		if (sm2_psi_server_accept(&server, &ctx) != 1) {
			error_print();
			goto end;
		}
	}
	if (client && sm2_psi_set_output(&ctx, format) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_set_threads(&ctx, threads) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_set_normalizer(&ctx, normalize, NULL) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_add_csv_column(&ctx, in, header, column) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_run(&ctx) != 1) {
		error_print();
		goto end;
	}
	if (client) {
		out = strcmp(output, "-") ? fopen(output, "wb") : stdout;
		if (!out) {
			perror(output);
			error_print();
			goto end;
		}
		if (sm2_psi_write_csv(&ctx, out, format) != 1) {
			error_print();
			goto end;
		}
	}
#ifdef SM2_PSI_ENABLE_TIMING
	sm2_psi_report_timing(&ctx, client);
#endif
	status = EXIT_SUCCESS;
end:
	if (out && out != stdout && fclose(out) != 0) {
		perror(output);
		error_print();
		status = EXIT_FAILURE;
	}
	if (in && in != stdin && fclose(in) != 0) {
		error_print();
		status = EXIT_FAILURE;
	}
	sm2_psi_ctx_cleanup(&ctx);
	sm2_psi_server_cleanup(&server);
	return status;
}
