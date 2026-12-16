/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef SM2_PSI_LOCAL_H
#define SM2_PSI_LOCAL_H

#include <gmssl/error.h>
#include <gmssl/tls.h>
#include <gmssl/sm2_z256.h>
#include <sm2_psi/sm2_psi.h>

#define PSI_POINT_SIZE 33
#define PSI_TOKEN_SIZE 16
#define PSI_FRAME_SIZE 16320
#define PSI_PAYLOAD_SIZE (PSI_FRAME_SIZE - 4)
#define PSI_BATCH_ITEMS ((PSI_PAYLOAD_SIZE - 64) / PSI_POINT_SIZE)
#define PSI_MAX_RECEIVED_POINTS (PSI_PAYLOAD_SIZE / PSI_POINT_SIZE)
#ifdef SM2_PSI_ENABLE_OPENMP
#define PSI_INPUT_BATCH_ITEMS PSI_BATCH_ITEMS
#else
#define PSI_INPUT_BATCH_ITEMS 1
#endif
#define PSI_DEFAULT_MAX_ITEMS 16000000

typedef struct {
	uint8_t bytes[PSI_TOKEN_SIZE];
} PSI_TOKEN;

typedef struct {
	PSI_TOKEN *slots;
	uint8_t *tags;
	size_t used;
	size_t cap;
	size_t hash_seed;
	uint64_t max_bytes;
} PSI_TABLE;

typedef struct {
	const uint8_t *data;
	size_t count;
	uint32_t index;
	int last;
} PSI_BATCH;

typedef struct {
	uint8_t digest[32];
	uint32_t index;
} PSI_KEY;

struct sm2_psi_ctx_st {
	int sliding;
	unsigned window;
	unsigned io_timeout;
	unsigned session_timeout;
	uint64_t deadline;
	SM2_PSI_LIMITS limits;
	uint64_t input_bytes;
	uint64_t temp_bytes;
	PSI_KEY *keys;
	size_t key_cap;
	size_t unique;
	uint32_t *row_map;
	uint32_t *order;
	TLS_CONNECT tls;
	TLS_CTX *client_tls;
	tls_socket_t sock;
	int socket_lib;
	int client;
	int verbose;
	int strict_normalize;
	uint32_t rule_id;
	int state;
	int csv_header_seen;
	int raw_items;
	int threads;
	size_t max_items;
	size_t count;
	size_t next_result;
	SM2_PSI_NORMALIZER normalize;
	void *normalize_arg;
	uint8_t *normalize_buf;
	size_t normalize_cap;
	sm2_z256_t secret;
	FILE *points;
	FILE *rows;
	int output_only;
	SM2_PSI_CSV_FORMAT output;
	uint8_t *matches;
	char *header;
	size_t headerlen;
#ifdef SM2_PSI_ENABLE_TIMING
	SM2_PSI_TIMING timing;
	int timing_error;
#endif
};

enum { PSI_INPUT, PSI_DONE, PSI_FAILED };

uint64_t sm2_psi_time_now(void);
int sm2_psi_connect_socket(tls_socket_t sock, const struct sockaddr_in *addr, unsigned seconds);
int sm2_psi_io(SM2_PSI_CTX *ctx, int op, uint8_t *data, size_t len, size_t *n);
enum { PSI_HANDSHAKE, PSI_SEND, PSI_RECV, PSI_SHUTDOWN };
#ifdef SM2_PSI_ENABLE_TIMING
void sm2_psi_time_accumulate(uint64_t *sum, int *error, uint64_t start);
#define PSI_TIME_START(start) uint64_t start = sm2_psi_time_now()
#define PSI_TIME_END(ctx, field, start) \
	sm2_psi_time_accumulate(&(ctx)->impl->timing.field, &(ctx)->impl->timing_error, start)
#define PSI_TIMING_ADD(ctx, field, amount) ((ctx)->impl->timing.field += (amount))
#else
#define PSI_TIME_START(start) ((void)0)
#define PSI_TIME_END(ctx, field, start) ((void)0)
#define PSI_TIMING_ADD(ctx, field, amount) ((void)0)
#endif

int sm2_psi_tls_configure(TLS_CTX *tls, const SM2_PSI_CONFIG *cfg, int client);
int sm2_psi_ctx_init(SM2_PSI_CTX *ctx, int client, size_t limit, int verbose);
int sm2_psi_tls_connect(SM2_PSI_CTX *ctx, TLS_CTX *tls, const char *name);
void sm2_psi_abort(SM2_PSI_CTX *ctx);
int sm2_psi_blind_batch(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, const uint8_t *points, uint8_t *out, int count);
int sm2_psi_add_batch(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, size_t count);
int sm2_psi_normalize_batch(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, size_t count, SM2_PSI_ITEM *normalized);
int sm2_psi_account_input(SM2_PSI_CTX *ctx, size_t bytes);
int sm2_psi_store_row(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *item, const char *row, size_t rowlen);
int sm2_psi_matched(const SM2_PSI_CTX *ctx, size_t index);
int sm2_psi_hash_to_point(const uint8_t *data, size_t len, SM2_Z256_POINT *point);
int sm2_psi_table_insert(PSI_TABLE *table, const PSI_TOKEN *token);
int sm2_psi_table_contains(const PSI_TABLE *table, const PSI_TOKEN *token);
int sm2_psi_insert_tokens(SM2_PSI_CTX *ctx, PSI_TABLE *table, const PSI_TOKEN *tokens, size_t count);
void sm2_psi_table_cleanup(PSI_TABLE *table);
int sm2_psi_put_option(uint8_t *out, size_t *len, unsigned field, uint64_t value);
int sm2_psi_get_option(const uint8_t *in, size_t len, unsigned field, uint64_t *value);
#define PSI_SLIDE_FIELD 1003
#define PSI_WINDOW_FIELD 1002
#define PSI_WINDOW_MAX 64
#define PSI_WINDOW_DEFAULT 32
#define PSI_RULE_FIELD 1001
int sm2_psi_encode_request(uint8_t *out, size_t *len, size_t count, int duplex);
int sm2_psi_decode_request(const uint8_t *in, size_t len, uint64_t *count, int *duplex);
int sm2_psi_encode_response(uint8_t *out, size_t *len, unsigned error, int duplex);
int sm2_psi_decode_response(const uint8_t *in, size_t len, unsigned *error, int *duplex);
int sm2_psi_encode_batch(uint8_t *out, size_t *len, int dual, const PSI_BATCH *batch);
int sm2_psi_decode_batch(const uint8_t *in, size_t len, int dual, PSI_BATCH *batch);

#endif
