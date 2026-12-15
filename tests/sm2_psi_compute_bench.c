/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <omp.h>
#include <gmssl/sm3.h>
#include "sm2_psi_local.h"

enum { KEY_BYTES = 7 };

// The repository's million-entry fixtures contain seven ASCII digits per row.
static int sm2_psi_read_keys(const char *path, SM2_PSI_ITEM *items, uint8_t *keys, size_t count)
{
	FILE *in = fopen(path, "rb");
	if (!in) {
		error_print();
		return -1;
	}
	for (size_t i = 0; i < count; i++) {
		char line[KEY_BYTES + 3];
		if (!fgets(line, sizeof(line), in)) {
			error_print();
			fclose(in);
			return -1;
		}
		if (strspn(line, "0123456789") != KEY_BYTES) {
			error_print();
			fclose(in);
			return -1;
		}
		if (strcmp(line + KEY_BYTES, "\n") && strcmp(line + KEY_BYTES, "\r\n")) {
			error_print();
			fclose(in);
			return -1;
		}
		memcpy(keys + i * KEY_BYTES, line, KEY_BYTES);
		items[i].data = keys + i * KEY_BYTES;
		items[i].len = KEY_BYTES;
	}
	if (fclose(in) != 0) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_blind(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, const uint8_t *peer, uint8_t *out, size_t count)
{
	const size_t limit = PSI_INPUT_BATCH_ITEMS;
	const size_t width = items ? PSI_POINT_SIZE : PSI_TOKEN_SIZE;
	for (size_t i = 0; i < count;) {
		size_t n = count - i < limit ? count - i : limit;
		if (sm2_psi_blind_batch(ctx, items ? items + i : NULL, peer ? peer + i * PSI_POINT_SIZE : NULL, out + i * width, (int)n) != 1) {
			error_print();
			return -1;
		}
		i += n;
	}
	return 1;
}

static int sm2_psi_measure(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items,
	const uint8_t *peer, uint8_t *out, size_t count, const char *label, uint64_t *ns)
{
	SM3_CTX hash;
	uint8_t digest[32];
	uint64_t start = sm2_psi_time_now();
	if (!start) {
		error_print();
		return -1;
	}
	if (sm2_psi_blind(ctx, items, peer, out, count) != 1) {
		error_print();
		return -1;
	}
	uint64_t end = sm2_psi_time_now();
	if (end <= start) {
		error_print();
		return -1;
	}
	*ns = end - start;
	sm3_init(&hash);
	sm3_update(&hash, out, count * (items ? PSI_POINT_SIZE : PSI_TOKEN_SIZE));
	sm3_finish(&hash, digest);
	printf("%s_ns=%" PRIu64 " %s_sm3=", label, *ns, label);
	for (size_t i = 0; i < sizeof(digest); i++) {
		printf("%02x", (unsigned)digest[i]);
	}
	putchar('\n');
	return 1;
}

int main(int argc, char **argv)
{
	const sm2_z256_t server_scalar = {UINT64_C(0xeedcba9876543217), UINT64_C(0x123456789abcdef0),
		UINT64_C(0x123456789abcdef9), UINT64_C(0x8abcd123456789ef)};
	const sm2_z256_t client_scalar = {UINT64_C(0x85be8366d12ef33b), UINT64_C(0x8f582c8ec95a73fa),
		UINT64_C(0x157ba0b2a151d717), UINT64_C(0xbfba8efba089abb4)};
	SM2_PSI_CTX server = {0}, client = {0};
	SM2_PSI_ITEM *items = NULL;
	uint8_t *keys = NULL, *peer = NULL, *out = NULL;
	size_t count = 1000000;
	uint64_t first, second;
	int ret = EXIT_FAILURE, team_size = 0;

	if ((argc != 4 && argc != 5) || strcmp(argv[1], "cpu")) {
		fputs("usage: sm2_psi_compute_bench cpu CLIENT_1M SERVER_1M [COUNT]\n", stderr);
		error_print();
		return EXIT_FAILURE;
	}
	if (argc == 5) {
		char *end;
		errno = 0;
		unsigned long value = strtoul(argv[4], &end, 10);
		if (errno || *end || value < 1 || value > 1000000) {
			fputs("Invalid fixture sample count\n", stderr);
			error_print();
			return EXIT_FAILURE;
		}
		count = (size_t)value;
	}
	int threads = omp_get_num_procs();
	omp_set_dynamic(0);
	if (sm2_psi_ctx_init(&client, 1, count, 0) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_set_threads(&client, threads) != 1) {
		error_print();
		goto end;
	}
#pragma omp parallel num_threads(threads)
	{
#pragma omp single
		team_size = omp_get_num_threads();
	}
	if (team_size != threads) {
		fprintf(stderr, "Requested %d OpenMP threads, runtime created %d\n", threads, team_size);
		error_print();
		goto end;
	}
	if (sm2_psi_ctx_init(&server, 0, count, 0) != 1) {
		error_print();
		goto end;
	}
	items = malloc(count * sizeof(*items));
	if (!items) {
		error_print();
		goto end;
	}
	keys = malloc(count * KEY_BYTES);
	if (!keys) {
		error_print();
		goto end;
	}
	peer = malloc(count * PSI_POINT_SIZE);
	if (!peer) {
		error_print();
		goto end;
	}
	out = malloc(count * PSI_POINT_SIZE);
	if (!out) {
		error_print();
		goto end;
	}
	if (sm2_psi_set_threads(&server, threads) != 1) {
		error_print();
		goto end;
	}
	sm2_z256_copy(server.impl->secret, server_scalar);
	sm2_z256_copy(client.impl->secret, client_scalar);
	printf("backend=%s omp_team=%d batch_items=%zu items_per_phase=%zu\n", argv[1], team_size, (size_t)PSI_INPUT_BATCH_ITEMS, count);
	fflush(stdout);
	if (sm2_psi_read_keys(argv[3], items, keys, count) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_blind(&server, items, NULL, peer, count) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_read_keys(argv[2], items, keys, count) != 1) {
		error_print();
		goto end;
	}
	sm2_psi_ctx_cleanup(&server);
	if (sm2_psi_measure(&client, items, NULL, out, count, "first", &first) != 1) {
		error_print();
		goto end;
	}
	if (sm2_psi_measure(&client, NULL, peer, out, count, "second", &second) != 1) {
		error_print();
		goto end;
	}
	printf("total_compute_ns=%" PRIu64 "\n", first + second);
	ret = EXIT_SUCCESS;
end:
	sm2_psi_ctx_cleanup(&server);
	sm2_psi_ctx_cleanup(&client);
	free(items);
	free(keys);
	free(peer);
	free(out);
	return ret;
}
