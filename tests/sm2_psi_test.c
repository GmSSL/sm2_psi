/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmssl/hex.h>
#include "sm2_psi_local.h"

#define CHECK(condition) do { \
	if (!(condition)) { \
		error_print(); \
		return -1; \
	} \
} while (0)

static int sm2_psi_test_lifecycle(void)
{
	SM2_PSI_SERVER server = {0};
	SM2_PSI_CTX ctx = {0};
	SM2_PSI_CONFIG cfg = {0};

	sm2_psi_server_cleanup(&server);
	sm2_psi_ctx_cleanup(&ctx);
	CHECK(sm2_psi_server_init(&server, &cfg) == -1);
	CHECK(sm2_psi_server_port(&server) == -1);
	CHECK(sm2_psi_server_accept(&server, &ctx) == -1);
	CHECK(sm2_psi_client_connect(&ctx, &cfg) == -1);
	sm2_psi_server_cleanup(&server);
	sm2_psi_ctx_cleanup(&ctx);
	for (int client = 0; client <= 1; client++) {
		CHECK(sm2_psi_ctx_init(&ctx, client, 10, 0) == 1);
		struct sm2_psi_ctx_st *live = ctx.impl;
		CHECK(sm2_psi_ctx_init(&ctx, client, 10, 0) == -1);
		CHECK(sm2_psi_server_accept(&server, &ctx) == -1);
		CHECK(sm2_psi_client_connect(&ctx, &cfg) == -1);
		CHECK(ctx.impl == live);
		CHECK(sm2_psi_set_threads(&ctx, 1) == 1);
		sm2_psi_ctx_cleanup(&ctx);
		sm2_psi_ctx_cleanup(&ctx);
		CHECK(sm2_psi_run(&ctx) == -1);
	}
	return 1;
}

static int sm2_psi_test_limits(void)
{
	SM2_PSI_CTX ctx = SM2_PSI_CTX_INIT;
	PSI_TABLE table = {0};
	PSI_TOKEN token = {{0}};
	table.max_bytes = 1024 * 17;
	for (unsigned i = 0; i < 768; i++) {
		memcpy(token.bytes, &i, sizeof(i));
		CHECK(sm2_psi_table_insert(&table, &token) == 1);
	}
	token.bytes[8] = 1;
	CHECK(sm2_psi_table_insert(&table, &token) == -1);
	CHECK(table.used == 768);
	sm2_psi_table_cleanup(&table);
	CHECK(sm2_psi_ctx_init(&ctx, 1, 10, 0) == 1);
	CHECK(sm2_psi_set_output(&ctx, SM2_PSI_CSV_INDEX) == 1);
	CHECK(!ctx.impl->rows);
	CHECK(sm2_psi_set_output(&ctx, SM2_PSI_CSV_ROWS) == -1);
	SM2_PSI_ITEM item = {(const uint8_t *)"123", 3};
	ctx.impl->limits.key_bytes = 2;
	CHECK(sm2_psi_add_items(&ctx, &item, 1) == -1);
	CHECK(ctx.impl->state == PSI_FAILED);
	sm2_psi_ctx_cleanup(&ctx);
	return 1;
}

static int sm2_psi_test_hash_to_point(void)
{
	SM2_Z256_POINT point;
	uint8_t got[PSI_POINT_SIZE], want[PSI_POINT_SIZE];
	size_t len;
	const char *vector = "02cbb21982b1859d399eceac5200ea524ea393dc8b5acf6a540e66da5fd7979eb4";
	CHECK(hex_to_bytes(vector, strlen(vector), want, &len) == 1);
	CHECK(len == sizeof(want));
	CHECK(sm2_psi_hash_to_point((const uint8_t *)"example", 7, &point) == 1);
	CHECK(sm2_z256_point_to_compressed_octets(&point, got) == 1);
	CHECK(memcmp(want, got, sizeof(got)) == 0);
	return 1;
}

static int sm2_psi_test_protocol(void)
{
	uint8_t out[PSI_PAYLOAD_SIZE];
	uint8_t sample[PSI_POINT_SIZE] = {2};
	const uint8_t proto[] = {0x0a, 3, 'e', 'n', 'c', 0x18, 3, 0x20, 1, 0x30, 1, 0x3a, 33};
	const uint8_t empty[] = {0x0a, 3, 'e', 'n', 'c', 0x20, 1};
	PSI_BATCH batch = {sample, 1, 3, 1};
	PSI_BATCH got;
	size_t len;
	uint64_t count;
	unsigned error;
	int duplex;
	for (int mode = 0; mode <= 1; mode++) {
		CHECK(sm2_psi_encode_request(out, &len, 123456789, mode) == 1);
		CHECK(sm2_psi_decode_request(out, len, &count, &duplex) == 1 && count == 123456789 && duplex == mode);
		CHECK(sm2_psi_decode_request(out, len - 1, &count, &duplex) == -1);
		CHECK(sm2_psi_encode_response(out, &len, 0, mode) == 1);
		CHECK(sm2_psi_decode_response(out, len, &error, &duplex) == 1 && error == 0 && duplex == mode);
	}
	out[len - 1] = 2;
	CHECK(sm2_psi_decode_response(out, len, &error, &duplex) == -1);
	CHECK(sm2_psi_encode_response(out, &len, 31100203, 1) == 1);
	CHECK(sm2_psi_decode_response(out, len, &error, &duplex) == 1 && error == 31100203 && !duplex);
	CHECK(sm2_psi_encode_batch(out, &len, 0, &batch) == 1);
	CHECK(len == sizeof(proto) + sizeof(sample) && memcmp(out, proto, sizeof(proto)) == 0);
	CHECK(sm2_psi_decode_batch(out, len, 0, &got) == 1 && got.index == 3 && got.last && got.count == 1);
	CHECK(sm2_psi_decode_batch(out, len, 1, &got) == -1);
	CHECK(sm2_psi_decode_batch(out, len - 1, 0, &got) == -1);
	CHECK(sm2_psi_decode_batch(empty, sizeof(empty), 0, &got) == 1 && !got.count && got.last);
	memset(out, 0x80, 10);
	CHECK(sm2_psi_decode_batch(out, 1, 0, &got) == -1);
	CHECK(sm2_psi_decode_batch(out, 10, 0, &got) == -1);
	return 1;
}

static int sm2_psi_test_table(size_t count)
{
	PSI_TABLE table = {0};
	PSI_TOKEN token = {{0}};
	for (size_t i = 0; i < count; i++) {
		memcpy(token.bytes, &i, sizeof(i));
		CHECK(sm2_psi_table_insert(&table, &token) == 1);
	}
	CHECK(table.used == count);
	for (size_t i = 0; i < count; i++) {
		memcpy(token.bytes, &i, sizeof(i));
		CHECK(sm2_psi_table_contains(&table, &token));
	}
	memset(token.bytes, 0, sizeof(token.bytes));
	CHECK(sm2_psi_table_insert(&table, &token) == 1 && table.used == count);
	token.bytes[15] = 1;
	CHECK(!sm2_psi_table_contains(&table, &token));
	sm2_psi_table_cleanup(&table);
	return 1;
}

static int sm2_psi_test_normalizers(void)
{
	const struct {
		SM2_PSI_NORMALIZER fn;
		const char *input;
		const char *expected;
	} cases[] = {
		{sm2_psi_normalize_trim, "\t A B\r\n", "A B"},
		{sm2_psi_normalize_lower, " \xc3\x89" "MAIL X ", "\xc3\x89" "mail x"},
		{sm2_psi_normalize_trim, " \t", ""},
		{sm2_psi_normalize_lower, NULL, ""},
		{sm2_psi_normalize_number, " +0001\t", "1"},
		{sm2_psi_normalize_number, "-0001", "-1"},
		{sm2_psi_normalize_number, "-000", "0"},
		{sm2_psi_normalize_number, "000123456789012345678901234567890", "123456789012345678901234567890"},
		{sm2_psi_normalize_number, "12.0", NULL},
		{sm2_psi_normalize_number, "1 2", NULL},
		{sm2_psi_normalize_number, "+", NULL},
		{sm2_psi_normalize_number, " ", NULL},
	};
	uint8_t out[64];
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const uint8_t *in = (const uint8_t *)cases[i].input;
		size_t inlen = in ? strlen(cases[i].input) : 0;
		size_t outlen = 0;
		SM2_PSI_NORMALIZER fn = cases[i].fn;
		if (!cases[i].expected) {
			CHECK(fn(in, inlen, NULL, &outlen, NULL) == -1);
			continue;
		}
		CHECK(fn(in, inlen, NULL, &outlen, NULL) == 1 && outlen == strlen(cases[i].expected));
		if (outlen) {
			size_t too_small = outlen - 1;
			CHECK(fn(in, inlen, out, &too_small, NULL) == -1);
		}
		CHECK(fn(in, inlen, out, &outlen, NULL) == 1 && outlen == strlen(cases[i].expected));
		CHECK(memcmp(out, cases[i].expected, outlen) == 0);
	}
	return 1;
}

static int sm2_psi_prefix_lower(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg)
{
	const char *prefix = arg;
	size_t prefixlen = strlen(prefix), keylen;
	if (sm2_psi_normalize_lower(in, inlen, NULL, &keylen, NULL) != 1) {
		error_print();
		return -1;
	}
	if (out && *outlen < prefixlen + keylen) {
		error_print();
		return -1;
	}
	if (out) {
		memcpy(out, prefix, prefixlen);
		if (sm2_psi_normalize_lower(in, inlen, out + prefixlen, &keylen, NULL) != 1) {
			error_print();
			return -1;
		}
	}
	*outlen = prefixlen + keylen;
	return 1;
}

static int sm2_psi_test_batch_api(SM2_PSI_CTX *ctx, int client, int use_normalizer)
{
	const uint8_t a[] = {'a', 0, 'b'}, b[] = {client && use_normalizer ? 'Y' : 'y'}, c[] = {'c'};
	const SM2_PSI_ITEM items[] = {{a, sizeof(a)}, {b, sizeof(b)}, {c, sizeof(c)}};
	SM2_PSI_RESULT result[2];
	SM2_PSI_TIMING timing;
	size_t n;
	char prefix[] = "custom:";
	if (use_normalizer) {
		CHECK(sm2_psi_set_normalizer(ctx, sm2_psi_prefix_lower, prefix) == 1);
	}
	CHECK(sm2_psi_add_items(ctx, items, 1) == 1);
	if (use_normalizer) {
		CHECK(sm2_psi_set_normalizer(ctx, NULL, NULL) == -1);
	}
	CHECK(sm2_psi_add_items(ctx, items + 1, client ? 2 : 1) == 1);
	CHECK(sm2_psi_run(ctx) == 1);
	if (client) {
		CHECK(sm2_psi_read_results(ctx, result, 2, &n) == 1 && n == 2);
		CHECK(result[0].index == 0 && result[0].matched);
		CHECK(result[1].index == 1 && result[1].matched);
		CHECK(sm2_psi_read_results(ctx, result, 2, &n) == 1 && n == 1);
		CHECK(result[0].index == 2 && !result[0].matched);
		CHECK(sm2_psi_read_results(ctx, result, 2, &n) == 0 && n == 0);
		n = 2;
		CHECK(sm2_psi_read_results(ctx, result, 2, &n) == 0 && n == 0);
	} else {
		CHECK(sm2_psi_read_results(ctx, result, 2, &n) == -1);
	}
#ifdef SM2_PSI_ENABLE_TIMING
	CHECK(sm2_psi_get_timing(ctx, &timing) == 1);
	CHECK(timing.local_items == (client ? 3u : 2u));
	CHECK(timing.peer_items == (client ? 2u : 3u));
	CHECK(timing.matched_items == (client ? 2u : 0u));
	CHECK(timing.sent_frames == (client ? 2u : 3u));
	CHECK(timing.received_frames == (client ? 3u : 2u));
	CHECK(timing.sent_bytes > timing.sent_frames * 4);
	CHECK(timing.received_bytes > timing.received_frames * 4);
	CHECK(timing.tls_handshake_ns > 0);
	CHECK(timing.unique_items == timing.local_items);
	CHECK(timing.temp_bytes >= timing.unique_items * PSI_POINT_SIZE);
	CHECK(timing.window == PSI_WINDOW_DEFAULT);
	CHECK(timing.input_ns > 0);
	// This C API fixture uses one worker.
	CHECK(timing.first_phase_ns >= timing.hash_to_point_ns + timing.first_blind_ns);
	CHECK(timing.run_ns >= timing.prepare_set_ns + timing.first_phase_ns + timing.second_blind_ns);
	CHECK(timing.first_scalar_mul_ns > 0 && timing.first_scalar_mul_ns <= timing.first_blind_ns);
	CHECK(timing.second_scalar_mul_ns > 0 && timing.second_scalar_mul_ns <= timing.second_blind_ns);
	CHECK(timing.run_ns >= timing.psi_handshake_ns + timing.tls_shutdown_ns);
	CHECK(timing.run_ns >= timing.tls_send_ns + timing.tls_recv_ns + timing.second_blind_ns + timing.table_build_ns + timing.match_ns);
	if (!client) {
		CHECK(timing.table_build_ns == 0 && timing.match_ns == 0 && timing.output_ns == 0);
	}
#else
	CHECK(sm2_psi_get_timing(ctx, &timing) == 0);
#endif
	return 1;
}

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>

static int sm2_psi_socket_pair_peer(int client, int fd, const char *file, int header, size_t column, int format, const char *name)
{
	SM2_PSI_CONFIG cfg = {0};
	SM2_PSI_CTX ctx = {0};
	TLS_CTX *tls = calloc(1, sizeof(*tls));
	FILE *in = NULL;
	int ret = -1;

	cfg.ca_cert_file = "ca.pem";
	cfg.cert_file = client ? "client.pem" : "server.pem";
	cfg.key_file = client ? "client.key" : "server.key";
	cfg.key_password = getenv("SM2_PSI_KEY_PASSWORD");
#ifdef SIGPIPE
	if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
		error_print();
		goto end;
	}
#endif
	if (!tls) {
		error_print();
		goto end;
	}
	if (sm2_psi_ctx_init(&ctx, client, PSI_DEFAULT_MAX_ITEMS, 1) != 1) {
		error_print();
		goto end;
	}
	ctx.impl->sock = fd;
	if (sm2_psi_tls_configure(tls, &cfg, client) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_tls_connect(&ctx, tls, client ? name : NULL) != 1) {
		error_print();
		goto end;
	}
	if (!strcmp(file, "batch") || !strcmp(file, "normalized-batch")) {
		if (sm2_psi_test_batch_api(&ctx, client, !strcmp(file, "normalized-batch")) != 1) {
			error_print();
			goto end;
		}
		ret = 1;
		goto end;
	}
	in = strcmp(file, "-") ? fopen(file, "rb") : stdin;
	if (!in) {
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
	if (client && sm2_psi_write_csv(&ctx, stdout, (SM2_PSI_CSV_FORMAT)format) != 1) {
		error_print();
		goto end;
	}
	ret = 1;
end:
	if (in && in != stdin && fclose(in) != 0) {
		error_print();
		ret = -1;
	}
	sm2_psi_ctx_cleanup(&ctx);
	if (tls) {
		tls_ctx_cleanup(tls);
		free(tls);
	}
	return ret;
}

// Bash cannot create a connected socket pair. Run both peers here and
// distinguish a mutual rejection from a crash or a one-sided failure.
static int sm2_psi_test_socketpair(char **args)
{
	int fd[2], status, client;
	int header = atoi(args[2]);
	pid_t pid, done;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) {
		error_print();
		return -1;
	}
	pid = fork();
	if (pid < 0) {
		close(fd[0]);
		close(fd[1]);
		error_print();
		return -1;
	}
	if (!pid) {
		close(fd[0]);
		if (!freopen("server.out", "w", stdout)) {
			error_print();
			_exit(2);
		}
		if (!freopen("server.log", "w", stderr)) {
			error_print();
			_exit(2);
		}
		if (sm2_psi_socket_pair_peer(0, fd[1], args[0], header, atoi(args[3]), 0, NULL) != 1) {
			error_print();
			exit(EXIT_FAILURE);
		}
		exit(EXIT_SUCCESS);
	}
	close(fd[1]);
	client = sm2_psi_socket_pair_peer(1, fd[0], args[1], header, atoi(args[4]), atoi(args[5]), args[6]);
	do {
		done = waitpid(pid, &status, 0);
	} while (done < 0 && errno == EINTR);
	if (done < 0) {
		error_print();
		return -1;
	}
	if (!WIFEXITED(status)) {
		error_print();
		return -1;
	}
	if (client < 0 && WEXITSTATUS(status) == EXIT_FAILURE) {
		return 0;
	}
	if (client != 1 || WEXITSTATUS(status) != EXIT_SUCCESS) {
		error_print();
		return -1;
	}
	return 1;
}
#endif

int main(int argc, char **argv)
{
#ifndef _WIN32
	if (argc == 9 && !strcmp(argv[1], "socketpair")) {
		int ret = sm2_psi_test_socketpair(argv + 2);
		if (ret == 0) {
			return 2;
		}
		if (ret < 0) {
			error_print();
			return EXIT_FAILURE;
		}
		return EXIT_SUCCESS;
	}
#endif
	if (argc == 3 && !strcmp(argv[1], "table")) {
		if (sm2_psi_test_table((size_t)strtoull(argv[2], NULL, 10)) != 1) {
			error_print();
			return EXIT_FAILURE;
		}
		return EXIT_SUCCESS;
	}
	if (sm2_psi_test_limits() != 1) {
		error_print();
		return EXIT_FAILURE;
	}
	if (sm2_psi_test_lifecycle() != 1) {
		error_print();
		return EXIT_FAILURE;
	}
	if (sm2_psi_test_hash_to_point() != 1) {
		error_print();
		return EXIT_FAILURE;
	}
	if (sm2_psi_test_normalizers() != 1) {
		error_print();
		return EXIT_FAILURE;
	}
	if (sm2_psi_test_protocol() != 1) {
		error_print();
		return EXIT_FAILURE;
	}
	if (sm2_psi_test_table(5000) != 1) {
		error_print();
		return EXIT_FAILURE;
	}
	return EXIT_SUCCESS;
}
