/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <stdlib.h>
#ifdef __linux__
#include <sys/ioctl.h>
#endif
#include <string.h>
#include <gmssl/endian.h>
#include <gmssl/error.h>
#include <gmssl/mem.h>
#include <gmssl/rand.h>
#include <gmssl/sm3.h>
#include <gmssl/x509_cer.h>
#include "sm2_psi_local.h"
#ifdef SM2_PSI_ENABLE_OPENMP
#include <omp.h>
#endif

struct sm2_psi_server_st {
	TLS_CTX tls;
	tls_socket_t sock;
	int socket_lib;
	int port;
	int verbose;
	SM2_PSI_LIMITS limits;
	unsigned window;
	unsigned io_timeout;
	unsigned session_timeout;
	int strict_normalize;
	uint32_t rule_id;
	size_t max_items;
};

static void sm2_psi_disconnect(SM2_PSI_CTX *ctx)
{
	if (tls_socket_is_valid(ctx->impl->sock)) {
		tls_socket_close(ctx->impl->sock);
		ctx->impl->sock = tls_socket_invalid();
	}
	tls_cleanup(&ctx->impl->tls);
	if (ctx->impl->client_tls) {
		tls_ctx_cleanup(ctx->impl->client_tls);
		free(ctx->impl->client_tls);
		ctx->impl->client_tls = NULL;
	}
	gmssl_secure_clear(ctx->impl->secret, sizeof(ctx->impl->secret));
}

void sm2_psi_abort(SM2_PSI_CTX *ctx)
{
	if (ctx && ctx->impl && ctx->impl->state == PSI_INPUT) {
		ctx->impl->state = PSI_FAILED;
		sm2_psi_disconnect(ctx);
	}
}

static int sm2_psi_config_valid(const SM2_PSI_CONFIG *cfg, int client)
{
	int valid = cfg && cfg->host && *cfg->host && cfg->port >= client && cfg->port <= 65535
		&& cfg->ca_cert_file && cfg->cert_file && cfg->key_file && cfg->key_password && cfg->window <= PSI_WINDOW_MAX && cfg->max_items <= INT32_MAX
		&& cfg->max_items <= SIZE_MAX / sizeof(PSI_KEY);
	return valid;
}

static size_t sm2_psi_max_items(const SM2_PSI_CONFIG *cfg)
{
	if (cfg->max_items) {
		return cfg->max_items;
	}
	return PSI_DEFAULT_MAX_ITEMS;
}

int sm2_psi_tls_configure(TLS_CTX *tls, const SM2_PSI_CONFIG *cfg, int client)
{
	const int suites[] = {TLS_cipher_sm4_gcm_sm3};
	const int groups[] = {TLS_curve_sm2p256v1};
	const int sigs[] = {TLS_sig_sm2sig_sm3};
	if (tls_ctx_init(tls, TLS_protocol_tls13, client) != 1) {
		error_print();
		return -1;
	}
	if (tls_ctx_set_cipher_suites(tls, suites, 1) != 1) {
		error_print();
		return -1;
	}
	if (tls_ctx_set_supported_groups(tls, groups, 1) != 1) {
		error_print();
		return -1;
	}
	if (tls_ctx_set_signature_algorithms(tls, sigs, 1) != 1) {
		error_print();
		return -1;
	}
	if (tls_ctx_set_ca_certificates(tls, cfg->ca_cert_file, 5) != 1) {
		error_print();
		return -1;
	}
	if (tls_ctx_set_certificate_and_key(tls, cfg->cert_file, cfg->key_file, cfg->key_password) != 1) {
		error_print();
		return -1;
	}
	if (!client && tls_ctx_enable_certificate_request(tls, 1) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_socket_prepare(tls_socket_t sock)
{
#ifdef SO_NOSIGPIPE
	int enabled = 1;
	if (setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0) {
		error_print();
		return -1;
	}
#else
	(void)sock;
#endif
	return 1;
}

void sm2_psi_server_cleanup(SM2_PSI_SERVER *server)
{
	if (server && server->impl) {
		if (tls_socket_is_valid(server->impl->sock)) {
			tls_socket_close(server->impl->sock);
		}
		tls_ctx_cleanup(&server->impl->tls);
		if (server->impl->socket_lib) {
			tls_socket_lib_cleanup();
		}
		free(server->impl);
		server->impl = NULL;
	}
}

int sm2_psi_server_init(SM2_PSI_SERVER *server, const SM2_PSI_CONFIG *cfg)
{
	struct sockaddr_in addr;
	tls_socklen_t len = sizeof(addr);

	if (!server || server->impl) {
		error_print();
		return -1;
	}
	if (!sm2_psi_config_valid(cfg, 0)) {
		error_print();
		return -1;
	}
	server->impl = calloc(1, sizeof(*server->impl));
	if (!server->impl) {
		error_print();
		return -1;
	}
	server->impl->sock = tls_socket_invalid();
	server->impl->window = cfg->window ? cfg->window : PSI_WINDOW_DEFAULT;
	server->impl->limits = cfg->limits;
	server->impl->io_timeout = cfg->io_timeout;
	server->impl->session_timeout = cfg->session_timeout;
	server->impl->strict_normalize = cfg->strict_normalize;
	server->impl->rule_id = cfg->rule_id;
	server->impl->max_items = sm2_psi_max_items(cfg);
	server->impl->verbose = cfg->verbose;
	if (tls_socket_lib_init() != 1) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	server->impl->socket_lib = 1;
	if (sm2_psi_tls_configure(&server->impl->tls, cfg, 0) != 1) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	if (tls_socket_get_addr(cfg->host, cfg->port ? cfg->port : 1, &addr) != 1) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	if (tls_socket_create(&server->impl->sock, AF_INET, SOCK_STREAM, IPPROTO_TCP) != 1) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	addr.sin_port = htons((uint16_t)cfg->port);
	if (tls_socket_bind(server->impl->sock, &addr) != 1) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	if (tls_socket_listen(server->impl->sock, 16) != 1) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	if (getsockname(server->impl->sock, (struct sockaddr *)&addr, &len) != 0) {
		error_print();
		sm2_psi_server_cleanup(server);
		return -1;
	}
	server->impl->port = ntohs(addr.sin_port);
	return 1;
}

int sm2_psi_server_port(const SM2_PSI_SERVER *server)
{
	if (!server || !server->impl) {
		error_print();
		return -1;
	}
	return server->impl->port;
}

static void sm2_psi_clear_keys(SM2_PSI_CTX *ctx)
{
	if (ctx->impl->keys) {
		gmssl_secure_clear(ctx->impl->keys, ctx->impl->count * sizeof(PSI_KEY));
		free(ctx->impl->keys);
		ctx->impl->keys = NULL;
	}
	free(ctx->impl->order);
	ctx->impl->order = NULL;
}

void sm2_psi_ctx_cleanup(SM2_PSI_CTX *ctx)
{
	if (ctx && ctx->impl) {
		sm2_psi_disconnect(ctx);
		if (ctx->impl->socket_lib) {
			tls_socket_lib_cleanup();
		}
		if (ctx->impl->points) {
			fclose(ctx->impl->points);
		}
		if (ctx->impl->rows) {
			fclose(ctx->impl->rows);
		}
		sm2_psi_clear_keys(ctx);
		free(ctx->impl->row_map);
		free(ctx->impl->matches);
		free(ctx->impl->header);
		free(ctx->impl->normalize_buf);
		free(ctx->impl);
		ctx->impl = NULL;
	}
}

int sm2_psi_ctx_init(SM2_PSI_CTX *ctx, int client, size_t limit, int verbose)
{
	if (!ctx || ctx->impl) {
		error_print();
		return -1;
	}
	ctx->impl = calloc(1, sizeof(*ctx->impl));
	if (!ctx->impl) {
		error_print();
		return -1;
	}
	ctx->impl->sock = tls_socket_invalid();
	ctx->impl->client = client;
	ctx->impl->max_items = limit;
	ctx->impl->verbose = verbose;
	ctx->impl->window = PSI_WINDOW_DEFAULT;
	ctx->impl->threads = 1;
	if (tls_socket_lib_init() != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	ctx->impl->socket_lib = 1;
	ctx->impl->points = tmpfile();
	if (!ctx->impl->points) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (client) {
		ctx->impl->rows = tmpfile();
		if (!ctx->impl->rows) {
			error_print();
			sm2_psi_ctx_cleanup(ctx);
			return -1;
		}
	}
	do {
		if (sm2_z256_rand_range(ctx->impl->secret, sm2_z256_order()) != 1) {
			error_print();
			sm2_psi_ctx_cleanup(ctx);
			return -1;
		}
	} while (sm2_z256_is_zero(ctx->impl->secret));
	return 1;
}

int sm2_psi_tls_connect(SM2_PSI_CTX *ctx, TLS_CTX *tls, const char *name)
{
	PSI_TIME_START(start);
	if (sm2_psi_socket_prepare(ctx->impl->sock) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (tls_init(&ctx->impl->tls, tls) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (tls_set_socket(&ctx->impl->tls, ctx->impl->sock) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (name && tls_set_hostname(&ctx->impl->tls, name) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (ctx->impl->session_timeout) {
		ctx->impl->deadline = sm2_psi_time_now() + UINT64_C(1000000000) * ctx->impl->session_timeout;
	}
	if (ctx->impl->deadline || ctx->impl->io_timeout) {
		if (tls_socket_set_nonblocking(ctx->impl->sock, 1) != 1) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
	}
	if (sm2_psi_io(ctx, PSI_HANDSHAKE, NULL, 0, NULL) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (!ctx->impl->tls.peer_cert_chain_len) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (ctx->impl->tls.verify_result != X509_verify_ok) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (ctx->impl->tls.cipher_suite != TLS_cipher_sm4_gcm_sm3) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, tls_handshake_ns, start);
	if (ctx->impl->verbose) {
		fprintf(stderr, "TLS 1.3 { cipher_suite = TLS_SM4_GCM_SM3, peer_certificate = verified }\n");
	}
	return 1;
}

int sm2_psi_server_accept(SM2_PSI_SERVER *server, SM2_PSI_CTX *ctx)
{
	struct sockaddr_in addr;
	if (!ctx || ctx->impl) {
		error_print();
		return -1;
	}
	if (!server || !server->impl) {
		error_print();
		return -1;
	}
	if (sm2_psi_ctx_init(ctx, 0, server->impl->max_items, server->impl->verbose) != 1) {
		error_print();
		return -1;
	}
	ctx->impl->window = server->impl->window;
	ctx->impl->limits = server->impl->limits;
	ctx->impl->io_timeout = server->impl->io_timeout;
	ctx->impl->session_timeout = server->impl->session_timeout;
	ctx->impl->strict_normalize = server->impl->strict_normalize;
	ctx->impl->rule_id = server->impl->rule_id;
	if (tls_socket_accept(server->impl->sock, &addr, &ctx->impl->sock) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (sm2_psi_tls_connect(ctx, &server->impl->tls, NULL) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	return 1;
}

int sm2_psi_client_connect(SM2_PSI_CTX *ctx, const SM2_PSI_CONFIG *cfg)
{
	struct sockaddr_in addr;
	if (!ctx || ctx->impl) {
		error_print();
		return -1;
	}
	if (!sm2_psi_config_valid(cfg, 1)) {
		error_print();
		return -1;
	}
	if (cfg->server_name && !*cfg->server_name) {
		error_print();
		return -1;
	}
	if (sm2_psi_ctx_init(ctx, 1, sm2_psi_max_items(cfg), cfg->verbose) != 1) {
		error_print();
		return -1;
	}
	ctx->impl->window = cfg->window ? cfg->window : PSI_WINDOW_DEFAULT;
	ctx->impl->limits = cfg->limits;
	ctx->impl->io_timeout = cfg->io_timeout;
	ctx->impl->session_timeout = cfg->session_timeout;
	ctx->impl->strict_normalize = cfg->strict_normalize;
	ctx->impl->rule_id = cfg->rule_id;
	if (!(ctx->impl->client_tls = calloc(1, sizeof(*ctx->impl->client_tls)))) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (sm2_psi_tls_configure(ctx->impl->client_tls, cfg, 1) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (tls_socket_get_addr(cfg->host, cfg->port, &addr) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (tls_socket_create(&ctx->impl->sock, AF_INET, SOCK_STREAM, IPPROTO_TCP) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (sm2_psi_connect_socket(ctx->impl->sock, &addr, cfg->connect_timeout) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	if (sm2_psi_tls_connect(ctx, ctx->impl->client_tls, cfg->server_name ? cfg->server_name : cfg->host) != 1) {
		error_print();
		sm2_psi_ctx_cleanup(ctx);
		return -1;
	}
	return 1;
}

static void sm2_psi_digest(const uint8_t *data, size_t len, uint8_t digest[32])
{
	SM3_CTX hash;
	sm3_init(&hash);
	if (len) {
		sm3_update(&hash, data, len);
	}
	sm3_finish(&hash, digest);
}

static int sm2_psi_digest_to_point(const uint8_t digest[32], SM2_Z256_POINT *point)
{
	const sm2_z256_t one = {1, 0, 0, 0};
	const uint64_t *p = sm2_z256_prime();
	sm2_z256_t x;
	uint8_t bytes[32];
	sm2_z256_from_bytes(x, digest);
	if (sm2_z256_cmp(x, p) >= 0) {
		sm2_z256_sub(x, x, p);
	}
	for (;;) {
		int ret;
		sm2_z256_to_bytes(x, bytes);
		ret = sm2_z256_point_from_x_bytes(point, bytes, 0);
		if (ret < 0) {
			error_print();
			return -1;
		}
		if (ret == 1) {
			return 1;
		}
		sm2_z256_modp_add(x, x, one);
	}
}

int sm2_psi_hash_to_point(const uint8_t *data, size_t len, SM2_Z256_POINT *point)
{
	uint8_t digest[32];
	sm2_psi_digest(data, len, digest);
	int ret = sm2_psi_digest_to_point(digest, point);
	return ret;
}

int sm2_psi_set_output(SM2_PSI_CTX *ctx, SM2_PSI_CSV_FORMAT format)
{
	if (!ctx || !ctx->impl || !ctx->impl->client || ctx->impl->state != PSI_INPUT || ctx->impl->count
		|| ctx->impl->csv_header_seen || ctx->impl->output_only
		|| (format != SM2_PSI_CSV_ROWS && format != SM2_PSI_CSV_INDEX && format != SM2_PSI_CSV_KEY)) {
		error_print();
		return -1;
	}
	if (format == SM2_PSI_CSV_INDEX) {
		FILE *rows = ctx->impl->rows;
		ctx->impl->rows = NULL;
		if (fclose(rows) != 0) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
	}
	ctx->impl->output = format;
	ctx->impl->output_only = 1;
	return 1;
}

int sm2_psi_set_threads(SM2_PSI_CTX *ctx, int threads)
{
	if (!ctx || !ctx->impl || ctx->impl->state != PSI_INPUT || threads < 1) {
		error_print();
		return -1;
	}
#ifdef SM2_PSI_ENABLE_OPENMP
	if (threads > 1) {
		int processors = omp_get_num_procs();
		if (threads > processors) {
			threads = processors;
		}
	}
#else
	if (threads > 1) {
		error_print();
		return -1;
	}
#endif
	ctx->impl->threads = threads;
	return 1;
}


#ifdef SM2_PSI_ENABLE_TIMING
#define BLIND_TIME_END(sum, start) sm2_psi_time_accumulate(&(sum), &clock_error, start)
#else
#define BLIND_TIME_END(sum, start) ((void)0)
#endif

// Local keys produce compressed points. Received points produce match tokens.
// Each worker owns its output slot. The caller publishes errors and results.
int sm2_psi_blind_batch(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, const uint8_t *points, uint8_t *out, int count)
{
	enum { INVALID_KEY = 1, HASH_ERROR = 2, INVALID_POINT = 4, ENCODE_ERROR = 8, INFINITY_POINT = 16 };
	int errors = 0;
#ifdef SM2_PSI_ENABLE_TIMING
	uint64_t hash_ns = 0, blind_ns = 0, mul_ns = 0;
	int clock_error = 0;
#endif
#ifdef SM2_PSI_ENABLE_OPENMP
	int threads = ctx->impl->threads < count ? ctx->impl->threads : count;
#ifdef SM2_PSI_ENABLE_TIMING
#pragma omp parallel for if(threads > 1) num_threads(threads) schedule(static) \
	reduction(|:errors,clock_error) reduction(+:hash_ns,blind_ns,mul_ns)
#else
#pragma omp parallel for if(threads > 1) num_threads(threads) schedule(static) reduction(|:errors)
#endif
#endif
	for (int i = 0; i < count; i++) {
		SM2_Z256_POINT point, blinded;
		uint8_t octets[PSI_POINT_SIZE];
		if (items) {
			if (!items[i].data && items[i].len) {
				errors |= INVALID_KEY;
				continue;
			}
			PSI_TIME_START(hash_start);
			int ret = ctx->impl->order ? sm2_psi_digest_to_point(items[i].data, &point)
				: sm2_psi_hash_to_point(items[i].data, items[i].len, &point);
			if (ret != 1) {
				errors |= HASH_ERROR;
				continue;
			}
			BLIND_TIME_END(hash_ns, hash_start);
		} else if (sm2_z256_point_from_octets(&point, points + i * PSI_POINT_SIZE, PSI_POINT_SIZE) != 1) {
			errors |= INVALID_POINT;
			continue;
		} else if (sm2_z256_point_is_at_infinity(&point)) {
			errors |= INFINITY_POINT;
			continue;
		}
		PSI_TIME_START(blind_start);
		PSI_TIME_START(mul_start);
		sm2_z256_point_mul(&blinded, ctx->impl->secret, &point);
		BLIND_TIME_END(mul_ns, mul_start);
		if (sm2_z256_point_to_compressed_octets(&blinded, octets) != 1) {
			errors |= ENCODE_ERROR;
			continue;
		}
		if (items) {
			BLIND_TIME_END(blind_ns, blind_start);
			memcpy(out + i * PSI_POINT_SIZE, octets, PSI_POINT_SIZE);
		} else {
			memcpy(out + i * PSI_TOKEN_SIZE, octets + PSI_POINT_SIZE - PSI_TOKEN_SIZE, PSI_TOKEN_SIZE);
		}
	}
	if (errors & INVALID_KEY) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (errors & HASH_ERROR) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (errors & INVALID_POINT) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (errors & INFINITY_POINT) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (errors & ENCODE_ERROR) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
#ifdef SM2_PSI_ENABLE_TIMING
	ctx->impl->timing_error |= clock_error;
	if (items) {
		ctx->impl->timing.hash_to_point_ns += hash_ns;
		ctx->impl->timing.first_blind_ns += blind_ns;
		ctx->impl->timing.first_scalar_mul_ns += mul_ns;
	} else {
		ctx->impl->timing.second_scalar_mul_ns += mul_ns;
	}
#endif
	return 1;
}

int sm2_psi_account_input(SM2_PSI_CTX *ctx, size_t bytes)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	if (c->limits.input_bytes && bytes > c->limits.input_bytes - c->input_bytes) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	c->input_bytes += bytes;
	return 1;
}

static int sm2_psi_account_temp(SM2_PSI_CTX *ctx, uint64_t bytes)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	if (c->limits.temp_bytes && bytes > c->limits.temp_bytes - c->temp_bytes) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	c->temp_bytes += bytes;
	return 1;
}

int sm2_psi_store_row(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *item, const char *row, size_t rowlen)
{
	size_t lengths[2] = {item->len, rowlen};
	if (!ctx->impl->client) {
		return 1;
	}
	struct sm2_psi_ctx_st *c = ctx->impl;
	if (!c->rows) {
		return 1;
	}
	size_t offset = c->output_only && c->output == SM2_PSI_CSV_ROWS;
	size_t bytes = c->output_only ? sizeof(size_t) : sizeof(lengths);
	if (c->output_only) {
		lengths[1-offset] = 0;
	}
	if (sm2_psi_account_temp(ctx, bytes + (uint64_t)lengths[0] + lengths[1]) != 1) {
		error_print();
		return -1;
	}
	if (fwrite(lengths + offset, bytes, 1, c->rows) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (lengths[0] && fwrite(item->data, 1, item->len, ctx->impl->rows) != item->len) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (lengths[1] && fwrite(row, 1, rowlen, ctx->impl->rows) != rowlen) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	return 1;
}

int sm2_psi_add_batch(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, size_t count)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	SM2_PSI_ITEM normalized[PSI_INPUT_BATCH_ITEMS];
	if (!count) {
		return 1;
	}
	if (c->deadline && sm2_psi_time_now() >= c->deadline) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	for (size_t i = 0; i < count; i++) {
		if (c->limits.key_bytes && items[i].len > c->limits.key_bytes) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
	}
	if (ctx->impl->normalize) {
		if (sm2_psi_normalize_batch(ctx, items, count, normalized) != 1) {
			error_print();
			return -1;
		}
		items = normalized;
	}
	if (c->count + count > c->key_cap) {
		size_t cap = c->key_cap + c->key_cap / 4 + 1024;
		if (cap > c->max_items) {
			cap = c->max_items;
		}
		PSI_KEY *keys = realloc(c->keys, cap * sizeof(*keys));
		if (!keys) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		c->keys = keys;
		c->key_cap = cap;
	}
	for (size_t i = 0; i < count; i++) {
		if (items[i].len && !items[i].data) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		PSI_KEY *key = &c->keys[c->count];
		sm2_psi_digest(items[i].data, items[i].len, key->digest);
		key->index = (uint32_t)c->count++;
	}
	return 1;
}

static int sm2_psi_key_cmp(const void *a, const void *b)
{
	int ret = memcmp(((const PSI_KEY *)a)->digest, ((const PSI_KEY *)b)->digest, 32);
	return ret;
}

// Compact equal digests, then shuffle indices using unbiased Fisher-Yates draws.
static int sm2_psi_prepare_set(SM2_PSI_CTX *ctx)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	uint32_t randoms[64];
	size_t left = 0;
	if (!c->count) {
		return 1;
	}
	qsort(c->keys, c->count, sizeof(PSI_KEY), sm2_psi_key_cmp);
	if (c->client && !(c->row_map = malloc(c->count * sizeof(uint32_t)))) {
		error_print();
		return -1;
	}
	for (size_t i = 0; i < c->count; i++) {
		uint32_t row = c->keys[i].index;
		if (!c->unique || sm2_psi_key_cmp(&c->keys[c->unique - 1], &c->keys[i])) {
			c->keys[c->unique++] = c->keys[i];
		}
		if (c->client) {
			c->row_map[row] = (uint32_t)c->unique - 1;
		}
	}
	if (!(c->order = malloc(c->unique * sizeof(uint32_t)))) {
		error_print();
		return -1;
	}
	for (uint32_t i = 0; i < c->unique; i++) {
		uint32_t n = i + 1, x;
		do {
			if (!left) {
				if (rand_bytes((uint8_t *)randoms, sizeof(randoms)) != 1) {
					error_print();
					return -1;
				}
				left = 64;
			}
			x = randoms[--left];
		} while (x < (0u - n) % n);
		uint32_t j = x % n;
		if (i != j) {
			c->order[i] = c->order[j];
		}
		c->order[j] = i;
	}
	if (c->client) {
		for (uint32_t i = 0; i < c->unique; i++) {
			c->keys[c->order[i]].index = i;
		}
		for (size_t i = 0; i < c->count; i++) {
			c->row_map[i] = c->keys[c->row_map[i]].index;
		}
	}
	return 1;
}

static int sm2_psi_blind_set(SM2_PSI_CTX *ctx)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	SM2_PSI_ITEM items[PSI_BATCH_ITEMS];
	uint8_t points[PSI_BATCH_ITEMS * PSI_POINT_SIZE];
	for (size_t i = 0; i < c->unique; ) {
		size_t n = c->unique - i;
		if (n > PSI_BATCH_ITEMS) {
			n = PSI_BATCH_ITEMS;
		}
		for (size_t j = 0; j < n; j++) {
			items[j].data = c->keys[c->order[i+j]].digest;
			items[j].len = 32;
		}
		if (c->deadline && sm2_psi_time_now() >= c->deadline) {
			error_print();
			return -1;
		}
		if (sm2_psi_blind_batch(ctx, items, NULL, points, (int)n) != 1) {
			error_print();
			return -1;
		}
		if (fwrite(points, PSI_POINT_SIZE, n, c->points) != n) {
			error_print();
			return -1;
		}
		i += n;
	}
	sm2_psi_clear_keys(ctx);
	return 1;
}

int sm2_psi_add_items(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, size_t count)
{
	if (!ctx || !ctx->impl || ctx->impl->state != PSI_INPUT || (!items && count) || count > ctx->impl->max_items - ctx->impl->count) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_START(start);
	const size_t batch_limit = PSI_INPUT_BATCH_ITEMS;
	for (size_t i = 0; i < count;) {
		size_t n = count - i < batch_limit ? count - i : batch_limit;
		for (size_t j = 0; j < n; j++) {
			if (sm2_psi_account_input(ctx, items[i+j].len) != 1) {
				error_print();
				return -1;
			}
		}
		if (sm2_psi_add_batch(ctx, items + i, n) != 1) {
			error_print();
			return -1;
		}
		if (ctx->impl->client) {
			for (size_t j = 0; j < n; j++) {
				if (sm2_psi_store_row(ctx, &items[i + j], NULL, 0) != 1) {
					error_print();
					return -1;
				}
			}
		}
		i += n;
	}
	ctx->impl->raw_items |= count != 0;
	PSI_TIME_END(ctx, input_ns, start);
	return 1;
}

static int sm2_psi_send_frame(SM2_PSI_CTX *ctx, uint8_t frame[PSI_FRAME_SIZE], size_t len)
{
	size_t sent = 0;
	PUTU32(frame, (uint32_t)len);
	PSI_TIME_START(start);
	if (sm2_psi_io(ctx, PSI_SEND, frame, len + 4, &sent) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (sent != len + 4) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, tls_send_ns, start);
	PSI_TIMING_ADD(ctx, sent_frames, 1);
	PSI_TIMING_ADD(ctx, sent_bytes, sent);
	return 1;
}

static int sm2_psi_read_exact(SM2_PSI_CTX *ctx, uint8_t *out, size_t len)
{
	while (len) {
		size_t n = 0;
		if (sm2_psi_io(ctx, PSI_RECV, out, len, &n) != 1) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (!n) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (n > len) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		out += n;
		len -= n;
	}
	return 1;
}

static int sm2_psi_recv_frame(SM2_PSI_CTX *ctx, uint8_t *buf, size_t *len)
{
	uint8_t header[4];
	PSI_TIME_START(start);
	if (sm2_psi_read_exact(ctx, header, sizeof(header)) != 1) {
		error_print();
		return -1;
	}
	*len = GETU32(header);
	if (!*len || *len > PSI_PAYLOAD_SIZE) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (sm2_psi_read_exact(ctx, buf, *len) != 1) {
		error_print();
		return -1;
	}
	PSI_TIME_END(ctx, tls_recv_ns, start);
	PSI_TIMING_ADD(ctx, received_frames, 1);
	PSI_TIMING_ADD(ctx, received_bytes, sizeof(header) + *len);
	return 1;
}

static void sm2_psi_trace_handshake(SM2_PSI_CTX *ctx, int sending, int response, uint64_t count, unsigned error)
{
	if (!ctx->impl->verbose) {
		return;
	}
	fprintf(stderr, "%s %s { ", sending ? "send" : "recv", response ? "HandshakeResponse" : "HandshakeRequest");
	if (response) {
		fprintf(stderr, "error_code = %u", error);
		if (!error) {
			fputs(", version = 1, point_octet_format = 2, bit_length_after_truncated = 128, result_to_rank = 1", stderr);
		}
	} else {
		fprintf(stderr, "version = 2, requester_rank = 1, item_num = %llu, result_to_rank = 1", (unsigned long long)count);
	}
	fputs(" }\n", stderr);
}

static uint64_t sm2_psi_rule(const SM2_PSI_CTX *ctx)
{
	SM2_PSI_NORMALIZER fn = ctx->impl->normalize;
	if (ctx->impl->rule_id) {
		uint64_t id = UINT64_C(0x100000000) + ctx->impl->rule_id;
		return id;
	}
	if (!fn) return 1;
	if (fn == sm2_psi_normalize_trim) return 2;
	if (fn == sm2_psi_normalize_lower) return 3;
	if (fn == sm2_psi_normalize_number) return 4;
	return 0;
}

// Only the client speculatively sends. Leave room for TLS overhead and
// kernel bookkeeping. When pressure rises, read one reply before refilling.
static int sm2_psi_send_room(tls_socket_t sock)
{
#if defined(SO_NWRITE) || defined(__linux__)
	int capacity = 0, queued = 0;
	tls_socklen_t len = sizeof(capacity);
	if (getsockopt(sock, SOL_SOCKET, SO_SNDBUF, &capacity, &len) != 0) {
		return 0;
	}
#ifdef SO_NWRITE
	if (getsockopt(sock, SOL_SOCKET, SO_NWRITE, &queued, &len) != 0) {
		return 0;
	}
#else
	if (ioctl(sock, TIOCOUTQ, &queued) != 0) {
		return 0;
	}
	capacity /= 2;
#endif
	if (queued >= 0 && capacity > queued && capacity - queued >= 2 * PSI_FRAME_SIZE) {
		return 1;
	}
#else
	(void)sock;
#endif
	return 0;
}

static int sm2_psi_select_window(SM2_PSI_CTX *ctx, const uint8_t *frame, size_t len, int duplex)
{
	uint64_t offered, sliding;
	if (sm2_psi_get_option(frame, len, PSI_SLIDE_FIELD, &sliding) != 1) {
		error_print();
		return -1;
	}
	if (sliding > 1 || (ctx->impl->client && sliding && !ctx->impl->sliding)) {
		error_print();
		return -1;
	}
	if (sm2_psi_get_option(frame, len, PSI_WINDOW_FIELD, &offered) != 1) {
		error_print();
		return -1;
	}
	if (offered > PSI_WINDOW_MAX || (ctx->impl->client && offered > ctx->impl->window)) {
		error_print();
		return -1;
	}
	if (!duplex || !offered) {
		ctx->impl->window = 1;
	} else if (offered < ctx->impl->window) {
		ctx->impl->window = (unsigned)offered;
	}
	ctx->impl->sliding = sliding && ctx->impl->window > 1;
	return 1;
}

static int sm2_psi_negotiate(SM2_PSI_CTX *ctx, size_t *peer_count, int *duplex)
{
	uint8_t frame[PSI_FRAME_SIZE];
	size_t len;
	uint64_t items = 0;
	unsigned error = 0;
	uint64_t rule = sm2_psi_rule(ctx), remote = 0;
	if (!rule && ctx->impl->strict_normalize) {
		error_print();
		return -1;
	}
	if (ctx->impl->client) {
		ctx->impl->sliding = ctx->impl->window > 1 && sm2_psi_send_room(ctx->impl->sock);
		if (sm2_psi_encode_request(frame + 4, &len, ctx->impl->unique, 1) != 1) {
			error_print();
			return -1;
		}
		if (!error && ctx->impl->sliding && sm2_psi_put_option(frame + 4, &len, PSI_SLIDE_FIELD, 1) != 1) {
			error_print();
			return -1;
		}
		if (!error && sm2_psi_put_option(frame + 4, &len, PSI_WINDOW_FIELD, ctx->impl->window) != 1) {
			error_print();
			return -1;
		}
		if (rule && !error && sm2_psi_put_option(frame + 4, &len, PSI_RULE_FIELD, rule) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_send_frame(ctx, frame, len) != 1) {
			error_print();
			return -1;
		}
		sm2_psi_trace_handshake(ctx, 1, 0, ctx->impl->unique, 0);
		if (sm2_psi_recv_frame(ctx, frame, &len) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_decode_response(frame, len, &error, duplex) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_get_option(frame, len, PSI_RULE_FIELD, &remote) != 1) {
			error_print();
			return -1;
		}
		if (!error && (remote || ctx->impl->strict_normalize) && remote != rule) {
			fprintf(stderr, "Incompatible PSI normalization rule\n");
			return -1;
		}
		if (!error && sm2_psi_select_window(ctx, frame, len, *duplex) != 1) {
			error_print();
			return -1;
		}
		sm2_psi_trace_handshake(ctx, 0, 1, 0, error);
		if (error) {
			error_print_msg("PSI handshake rejected with PPCA code %u\n", error);
			return -1;
		}
	} else {
		if (sm2_psi_recv_frame(ctx, frame, &len) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_decode_request(frame, len, &items, duplex) != 1) {
			error_print();
			error = 31100203;
		} else if (sm2_psi_get_option(frame, len, PSI_RULE_FIELD, &remote) != 1) {
			error_print();
			return -1;
		} else if ((remote || ctx->impl->strict_normalize) && remote != rule) {
			fprintf(stderr, "Incompatible PSI normalization rule\n");
			error = 31100203;
		} else if (items > ctx->impl->max_items) {
			error_print();
			error = 31100101;
		}
		if (!error && sm2_psi_select_window(ctx, frame, len, *duplex) != 1) {
			error_print();
			return -1;
		}
		if (!error) {
			sm2_psi_trace_handshake(ctx, 0, 0, items, 0);
		}
		if (sm2_psi_encode_response(frame + 4, &len, error, *duplex) != 1) {
			error_print();
			return -1;
		}
		if (!error && ctx->impl->sliding && sm2_psi_put_option(frame + 4, &len, PSI_SLIDE_FIELD, 1) != 1) {
			error_print();
			return -1;
		}
		if (!error && sm2_psi_put_option(frame + 4, &len, PSI_WINDOW_FIELD, ctx->impl->window) != 1) {
			error_print();
			return -1;
		}
		if (rule && !error && sm2_psi_put_option(frame + 4, &len, PSI_RULE_FIELD, rule) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_send_frame(ctx, frame, len) != 1) {
			error_print();
			return -1;
		}
		sm2_psi_trace_handshake(ctx, 1, 1, 0, error);
		if (error) {
			error_print_msg("PSI handshake rejected with PPCA code %u\n", error);
			return -1;
		}
		*peer_count = (size_t)items;
	}
	if (ctx->impl->verbose) {
		fprintf(stderr, "PSI sliding = %d\n", ctx->impl->sliding);
		fprintf(stderr, "PSI exchange mode = %s, window = %u\n", *duplex ? "bidirectional" : "serial", ctx->impl->window);
	}
	return 1;
}

static void sm2_psi_trace_batch(SM2_PSI_CTX *ctx, int sending, int dual, const PSI_BATCH *batch, size_t len)
{
	if (ctx->impl->verbose) {
		fprintf(stderr, "%s EcdhPsiCipherBatch { type = %s, batch_index = %u, "
			"is_last_batch = %s, count = %zu, message_bytes = %zu }\n",
			sending ? "send" : "recv", dual ? "dual.enc" : "enc",
			(unsigned)batch->index, batch->last ? "true" : "false", batch->count, len);
	}
}

typedef struct {
	size_t items;
	uint32_t index;
	int finished;
} PSI_STREAM;

static int sm2_psi_send_batch(SM2_PSI_CTX *ctx, FILE *store, size_t count, int dual, PSI_STREAM *stream)
{
	uint8_t frame[PSI_FRAME_SIZE];
	uint8_t data[PSI_BATCH_ITEMS * PSI_POINT_SIZE];
	size_t remaining = count - stream->items;
	size_t width = dual ? PSI_TOKEN_SIZE : PSI_POINT_SIZE;
	size_t len;
	PSI_BATCH batch = {data, 0, stream->index, 0};

	batch.count = remaining < PSI_BATCH_ITEMS ? remaining : PSI_BATCH_ITEMS;
	batch.last = remaining == batch.count;
	if (fread(data, width, batch.count, store) != batch.count) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (sm2_psi_encode_batch(frame + 4, &len, dual, &batch) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (sm2_psi_send_frame(ctx, frame, len) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	sm2_psi_trace_batch(ctx, 1, dual, &batch, len);
	stream->index++;
	stream->items += batch.count;
	stream->finished = batch.last;
	return 1;
}

static int sm2_psi_send_batches(SM2_PSI_CTX *ctx, FILE *store, size_t count, int dual)
{
	PSI_STREAM stream = {0};
	if (fseek(store, 0, SEEK_SET) != 0) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	while (!stream.finished) {
		if (sm2_psi_send_batch(ctx, store, count, dual, &stream) != 1) {
			error_print();
			return -1;
		}
	}
	return 1;
}

int sm2_psi_insert_tokens(SM2_PSI_CTX *ctx, PSI_TABLE *table, const PSI_TOKEN *tokens, size_t count)
{
	PSI_TIME_START(table_start);
	for (size_t i = 0; i < count; i++) {
		if (sm2_psi_table_insert(table, &tokens[i]) != 1) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
	}
	PSI_TIME_END(ctx, table_build_ns, table_start);
	return 1;
}

static int sm2_psi_process_batch(SM2_PSI_CTX *ctx, const PSI_BATCH *batch, int dual, size_t offset, FILE *store, PSI_TABLE *table)
{
	if (!batch->count) {
		return 1;
	}
	if (dual) {
		PSI_TIME_START(match_start);
		for (size_t i = 0; i < batch->count; i++) {
			PSI_TOKEN token;
			memcpy(token.bytes, batch->data + i * PSI_TOKEN_SIZE, PSI_TOKEN_SIZE);
			if (sm2_psi_table_contains(table, &token)) {
				ctx->impl->matches[(offset + i) / 8] |= (uint8_t)(1u << ((offset + i) % 8));
			}
		}
		PSI_TIME_END(ctx, match_ns, match_start);
	} else {
		PSI_TOKEN tokens[PSI_MAX_RECEIVED_POINTS];
		PSI_TIME_START(blind_start);
		if (sm2_psi_blind_batch(ctx, NULL, batch->data, (uint8_t *)&tokens, (int)batch->count) != 1) {
			error_print();
			return -1;
		}
		PSI_TIME_END(ctx, second_blind_ns, blind_start);
		if (store) {
			if (fwrite(tokens, sizeof(*tokens), batch->count, store) != batch->count) {
				error_print();
				sm2_psi_abort(ctx);
				return -1;
			}
		} else if (sm2_psi_insert_tokens(ctx, table, tokens, batch->count) != 1) {
			error_print();
			return -1;
		}
	}
	return 1;
}

static int sm2_psi_recv_batch(SM2_PSI_CTX *ctx, uint8_t *buf, int dual, size_t expected, PSI_STREAM *stream, PSI_BATCH *batch)
{
	size_t len;
	size_t limit = expected == SIZE_MAX ? ctx->impl->max_items : expected;
	if (sm2_psi_recv_frame(ctx, buf, &len) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (sm2_psi_decode_batch(buf, len, dual, batch) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (batch->index != stream->index) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (batch->count > limit - stream->items) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (batch->last && expected != SIZE_MAX && stream->items + batch->count != expected) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	sm2_psi_trace_batch(ctx, 0, dual, batch, len);
	stream->items += batch->count;
	stream->index++;
	stream->finished = batch->last;
	return 1;
}

static int sm2_psi_recv_batches(SM2_PSI_CTX *ctx, int dual, size_t expected, FILE *store, PSI_TABLE *table)
{
	uint8_t buf[PSI_FRAME_SIZE];
	PSI_STREAM stream = {0};
	while (!stream.finished) {
		PSI_BATCH batch;
		if (sm2_psi_recv_batch(ctx, buf, dual, expected, &stream, &batch) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_process_batch(ctx, &batch, dual, stream.items - batch.count, store, table) != 1) {
			error_print();
			return -1;
		}
	}
	if (!dual) {
		PSI_TIMING_ADD(ctx, peer_items, stream.items);
	}
	return 1;
}

typedef struct {
	uint8_t frame[PSI_FRAME_SIZE];
	PSI_BATCH batch;
} PSI_PENDING;

// Keep a bounded queue of received frames. Drain the sender before swapping
// directions, even when the TCP buffers hold less than a full window.
static int sm2_psi_pipeline(SM2_PSI_CTX *ctx, size_t expected, FILE *store, PSI_TABLE *table, PSI_PENDING *pending)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	PSI_STREAM outgoing = {0}, incoming = {0};
	while (!incoming.finished || !outgoing.finished) {
		unsigned queued = 0;
		for (int phase = 0; phase < 2; phase++) {
			if (c->client == (phase == 0)) {
				for (unsigned i = 0; i < c->window && !outgoing.finished; i++) {
					if (sm2_psi_send_batch(ctx, c->points, c->unique, 0, &outgoing) != 1) {
						error_print();
						return -1;
					}
				}
			} else {
				while (queued < c->window && !incoming.finished) {
					PSI_PENDING *p = &pending[queued++];
					if (sm2_psi_recv_batch(ctx, p->frame, 0, expected, &incoming, &p->batch) != 1) {
						error_print();
						return -1;
					}
				}
			}
		}
		// Both peers can now reblind concurrently. Point batches need no row offset.
		for (unsigned i = 0; i < queued; i++) {
			if (sm2_psi_process_batch(ctx, &pending[i].batch, 0, 0, store, table) != 1) {
				error_print();
				return -1;
			}
		}
	}
	PSI_TIMING_ADD(ctx, peer_items, incoming.items);
	return 1;
}

// The server replies once per received batch until one side reaches EOF.
// A reply frees a client credit. Refill before computing to hide link delay.
static int sm2_psi_slide(SM2_PSI_CTX *ctx, size_t expected, FILE *store, PSI_TABLE *table)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	PSI_STREAM tx = {0}, rx = {0};
	uint8_t frame[PSI_FRAME_SIZE];
	while (!rx.finished || !tx.finished) {
		if (c->client) {
			while (!tx.finished && (rx.finished || tx.index == rx.index
				|| (tx.index - rx.index < c->window && sm2_psi_send_room(c->sock)))) {
				if (sm2_psi_send_batch(ctx, c->points, c->unique, 0, &tx) != 1) {
					error_print();
					return -1;
				}
			}
		}
		PSI_BATCH batch;
		int received = !rx.finished;
		if (received && sm2_psi_recv_batch(ctx, frame, 0, expected, &rx, &batch) != 1) {
			error_print();
			return -1;
		}
		if (!tx.finished && (!c->client || rx.finished || tx.index == rx.index || sm2_psi_send_room(c->sock))) {
			if (sm2_psi_send_batch(ctx, c->points, c->unique, 0, &tx) != 1) {
				error_print();
				return -1;
			}
		}
		if (received && sm2_psi_process_batch(ctx, &batch, 0, 0, store, table) != 1) {
			error_print();
			return -1;
		}
	}
	PSI_TIMING_ADD(ctx, peer_items, rx.items);
	return 1;
}

static int sm2_psi_exchange_points(SM2_PSI_CTX *ctx, size_t peer_count, int duplex, FILE *store, PSI_TABLE *table)
{
	if (!duplex) {
		if (ctx->impl->client) {
			if (sm2_psi_send_batches(ctx, ctx->impl->points, ctx->impl->unique, 0) != 1) {
				error_print();
				return -1;
			}
			if (sm2_psi_recv_batches(ctx, 0, peer_count, store, table) != 1) {
				error_print();
				return -1;
			}
			return 1;
		}
		if (sm2_psi_recv_batches(ctx, 0, peer_count, store, table) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_send_batches(ctx, ctx->impl->points, ctx->impl->unique, 0) != 1) {
			error_print();
			return -1;
		}
		return 1;
	}
	if (fseek(ctx->impl->points, 0, SEEK_SET) != 0) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (ctx->impl->sliding) {
		int ret = sm2_psi_slide(ctx, peer_count, store, table);
		return ret;
	}
	PSI_PENDING *pending = malloc(ctx->impl->window * sizeof(*pending));
	if (!pending) {
		error_print();
		return -1;
	}
	int ret = sm2_psi_pipeline(ctx, peer_count, store, table, pending);
	free(pending);
	return ret;
}

static int sm2_psi_exchange(SM2_PSI_CTX *ctx, size_t peer_count, int duplex)
{
	if (ctx->impl->client) {
		PSI_TABLE table = {0};
		table.max_bytes = ctx->impl->limits.table_bytes;
		if (ctx->impl->unique && !(ctx->impl->matches = calloc((ctx->impl->unique + 7) / 8, 1))) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (sm2_psi_exchange_points(ctx, SIZE_MAX, duplex, NULL, &table) != 1) {
			error_print();
			sm2_psi_table_cleanup(&table);
			return -1;
		}
		if (sm2_psi_recv_batches(ctx, 1, ctx->impl->unique, NULL, &table) != 1) {
			error_print();
			sm2_psi_table_cleanup(&table);
			return -1;
		}
		sm2_psi_table_cleanup(&table);
	} else {
		FILE *dual = tmpfile();
		if (!dual) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (sm2_psi_exchange_points(ctx, peer_count, duplex, dual, NULL) != 1) {
			error_print();
			fclose(dual);
			return -1;
		}
		if (sm2_psi_send_batches(ctx, dual, peer_count, 1) != 1) {
			error_print();
			fclose(dual);
			return -1;
		}
		if (fclose(dual) != 0) {
			error_print();
			return -1;
		}
	}
	return 1;
}

int sm2_psi_run(SM2_PSI_CTX *ctx)
{
	size_t peer_count = 0;
	int duplex = 0;
	if (!ctx || !ctx->impl || ctx->impl->state != PSI_INPUT) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_START(run_start);
	if (ctx->impl->rows && fflush(ctx->impl->rows) != 0) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_START(prepare_start);
	if (sm2_psi_prepare_set(ctx) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, prepare_set_ns, prepare_start);
	PSI_TIME_START(handshake_start);
	if (sm2_psi_negotiate(ctx, &peer_count, &duplex) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, psi_handshake_ns, handshake_start);
	uint64_t storage = (uint64_t)ctx->impl->unique * PSI_POINT_SIZE;
	if (!ctx->impl->client) {
		storage += (uint64_t)peer_count * PSI_TOKEN_SIZE;
	}
	if (sm2_psi_account_temp(ctx, storage) != 1) {
		error_print();
		return -1;
	}
	PSI_TIME_START(first_start);
	if (sm2_psi_blind_set(ctx) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, first_phase_ns, first_start);
	if (sm2_psi_exchange(ctx, peer_count, duplex) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_START(shutdown_start);
	if (sm2_psi_io(ctx, PSI_SHUTDOWN, NULL, 0, NULL) != 1) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	if (!ctx->impl->tls.close_notify_received) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, tls_shutdown_ns, shutdown_start);
	if (fclose(ctx->impl->points) != 0) {
		error_print();
		ctx->impl->points = NULL;
		sm2_psi_abort(ctx);
		return -1;
	}
	ctx->impl->points = NULL;
	sm2_psi_disconnect(ctx);
#ifdef SM2_PSI_ENABLE_TIMING
	if (ctx->impl->client) {
		for (size_t i = 0; i < ctx->impl->count; i++) {
			PSI_TIMING_ADD(ctx, matched_items, sm2_psi_matched(ctx, i));
		}
	}
#endif
	ctx->impl->state = PSI_DONE;
	PSI_TIME_END(ctx, run_ns, run_start);
	return 1;
}

int sm2_psi_matched(const SM2_PSI_CTX *ctx, size_t index)
{
	index = ctx->impl->row_map[index];
	int matched = (ctx->impl->matches[index / 8] >> (index % 8)) & 1;
	return matched;
}

int sm2_psi_read_results(SM2_PSI_CTX *ctx, SM2_PSI_RESULT *results, size_t capacity, size_t *count)
{
	size_t n;
	if (!ctx || !ctx->impl || ctx->impl->state != PSI_DONE || !ctx->impl->client || !results || !capacity || !count) {
		error_print();
		return -1;
	}
	PSI_TIME_START(start);
	n = ctx->impl->count - ctx->impl->next_result;
	if (n > capacity) {
		n = capacity;
	}
	for (size_t i = 0; i < n; i++) {
		results[i].index = ctx->impl->next_result;
		results[i].matched = sm2_psi_matched(ctx, ctx->impl->next_result++);
	}
	*count = n;
	PSI_TIME_END(ctx, output_ns, start);
	if (!n) {
		return 0;
	}
	return 1;
}
