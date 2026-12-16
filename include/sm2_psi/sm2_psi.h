/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef SM2_PSI_H
#define SM2_PSI_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

// Zero-initialize handles before first use. Do not copy live handles.
#define SM2_PSI_CTX_INIT {NULL}
#define SM2_PSI_SERVER_INIT {NULL}
typedef struct {
	struct sm2_psi_ctx_st *impl;
} SM2_PSI_CTX;

typedef struct {
	struct sm2_psi_server_st *impl;
} SM2_PSI_SERVER;

typedef struct {
	size_t key_bytes;
	size_t row_bytes;
	uint64_t input_bytes;
	uint64_t temp_bytes;
	uint64_t table_bytes;
} SM2_PSI_LIMITS;

typedef struct {
	const char *host;
	int port;
	const char *ca_cert_file;
	const char *cert_file;
	const char *key_file;
	const char *key_password;
	const char *server_name;
	size_t max_items;
	int verbose;
	unsigned window; // 0 selects the default. Otherwise 1..64 batches.
	unsigned connect_timeout;
	unsigned io_timeout;
	unsigned session_timeout;
	int strict_normalize;
	uint32_t rule_id; // Optional application-defined, versioned key semantics.
	SM2_PSI_LIMITS limits;
} SM2_PSI_CONFIG;

typedef struct {
	const uint8_t *data;
	size_t len;
} SM2_PSI_ITEM;

// NULL out queries size. Otherwise *outlen changes from capacity to bytes written.
typedef int (*SM2_PSI_NORMALIZER)(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg);

typedef struct {
	size_t index;
	int matched;
} SM2_PSI_RESULT;

typedef enum {
	SM2_PSI_CSV_ROWS,
	SM2_PSI_CSV_INDEX,
	SM2_PSI_CSV_KEY
} SM2_PSI_CSV_FORMAT;

// Nanoseconds. Per-item crypto times are summed across threads.
typedef struct {
	uint64_t tls_handshake_ns;
	uint64_t input_ns;
	uint64_t hash_to_point_ns;
	uint64_t first_blind_ns;
	uint64_t run_ns;
	uint64_t psi_handshake_ns;
	uint64_t tls_send_ns;
	uint64_t tls_recv_ns;
	uint64_t second_blind_ns;
	uint64_t table_build_ns;
	uint64_t match_ns;
	uint64_t tls_shutdown_ns;
	uint64_t output_ns;
	uint64_t local_items;
	uint64_t peer_items;
	uint64_t matched_items;
	uint64_t sent_frames;
	uint64_t received_frames;
	uint64_t sent_bytes;
	uint64_t received_bytes;
	uint64_t first_scalar_mul_ns;
	uint64_t second_scalar_mul_ns;
	uint64_t prepare_set_ns;
	uint64_t first_phase_ns;
	uint64_t unique_items;
	uint64_t temp_bytes;
	unsigned window;
	int sliding;
} SM2_PSI_TIMING;

// Status: 1 success, negative error, 0 special case.
// Keep the server alive until all accepted sessions finish.
int sm2_psi_server_init(SM2_PSI_SERVER *server, const SM2_PSI_CONFIG *config);
// Returns the listening port or -1.
int sm2_psi_server_port(const SM2_PSI_SERVER *server);
void sm2_psi_server_cleanup(SM2_PSI_SERVER *server);

// Both accept and connect initialize ctx. Release it with sm2_psi_ctx_cleanup.
int sm2_psi_server_accept(SM2_PSI_SERVER *server, SM2_PSI_CTX *ctx);
int sm2_psi_client_connect(SM2_PSI_CTX *ctx, const SM2_PSI_CONFIG *config);
void sm2_psi_ctx_cleanup(SM2_PSI_CTX *ctx);

// Optional before input. Without this call all output formats remain available.
int sm2_psi_set_output(SM2_PSI_CTX *ctx, SM2_PSI_CSV_FORMAT format);
int sm2_psi_set_threads(SM2_PSI_CTX *ctx, int threads);

// Set before input. NULL selects exact matching. The caller owns arg.
int sm2_psi_set_normalizer(SM2_PSI_CTX *ctx, SM2_PSI_NORMALIZER normalize, void *arg);

int sm2_psi_normalize_trim(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg);
int sm2_psi_normalize_lower(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg);
int sm2_psi_normalize_number(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg);

int sm2_psi_add_items(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, size_t count);
// Column 0 selects whole lines. CSV columns start at 1.
int sm2_psi_add_csv(SM2_PSI_CTX *ctx, FILE *in, int has_header);
int sm2_psi_add_csv_column(SM2_PSI_CTX *ctx, FILE *in, int has_header, size_t column);
int sm2_psi_run(SM2_PSI_CTX *ctx);

// Client only. EOF returns 0 and sets *count to 0.
int sm2_psi_read_results(SM2_PSI_CTX *ctx, SM2_PSI_RESULT *results, size_t capacity, size_t *count);
int sm2_psi_write_csv(SM2_PSI_CTX *ctx, FILE *out, SM2_PSI_CSV_FORMAT format);

// Returns 0 when timing is disabled.
int sm2_psi_get_timing(const SM2_PSI_CTX *ctx, SM2_PSI_TIMING *timing);

#ifdef __cplusplus
}
#endif
#endif
