/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <stdlib.h>
#include <string.h>
#include "sm2_psi_local.h"

static int sm2_psi_ascii_space(uint8_t ch)
{
	int space = ch == ' ' || (ch >= '\t' && ch <= '\r');
	return space;
}

static SM2_PSI_ITEM sm2_psi_trim_key(const uint8_t *in, size_t len)
{
	size_t start = 0;
	while (start < len && sm2_psi_ascii_space(in[start])) {
		start++;
	}
	while (start < len && sm2_psi_ascii_space(in[len - 1])) {
		len--;
	}
	SM2_PSI_ITEM key = {start < len ? in + start : NULL, len - start};
	return key;
}

static int sm2_psi_output_size(uint8_t *out, size_t *outlen, size_t required)
{
	if (!outlen || (out && *outlen < required)) {
		error_print();
		return -1;
	}
	*outlen = required;
	return 1;
}

static int sm2_psi_normalize_text(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, int fold_case)
{
	if (!in && inlen) {
		error_print();
		return -1;
	}
	SM2_PSI_ITEM key = sm2_psi_trim_key(in, inlen);
	if (sm2_psi_output_size(out, outlen, key.len) != 1) {
		error_print();
		return -1;
	}
	if (out) {
		for (size_t i = 0; i < key.len; i++) {
			uint8_t ch = key.data[i];
			out[i] = fold_case && ch >= 'A' && ch <= 'Z' ? (uint8_t)(ch + ('a' - 'A')) : ch;
		}
	}
	return 1;
}

int sm2_psi_normalize_trim(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg)
{
	(void)arg;
	if (sm2_psi_normalize_text(in, inlen, out, outlen, 0) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

int sm2_psi_normalize_lower(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg)
{
	(void)arg;
	if (sm2_psi_normalize_text(in, inlen, out, outlen, 1) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

int sm2_psi_normalize_number(const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen, void *arg)
{
	(void)arg;
	if (!in && inlen) {
		error_print();
		return -1;
	}
	SM2_PSI_ITEM key = sm2_psi_trim_key(in, inlen);
	if (!key.len) {
		error_print();
		return -1;
	}
	int negative = key.data[0] == '-';
	size_t first = negative || key.data[0] == '+';
	if (first == key.len) {
		error_print();
		return -1;
	}
	for (size_t i = first; i < key.len; i++) {
		if (key.data[i] < '0' || key.data[i] > '9') {
			error_print();
			return -1;
		}
	}
	while (first < key.len - 1 && key.data[first] == '0') {
		first++;
	}
	negative = negative && key.data[first] != '0';
	if (sm2_psi_output_size(out, outlen, key.len - first + (size_t)negative) != 1) {
		error_print();
		return -1;
	}
	if (out) {
		if (negative) {
			*out++ = '-';
		}
		memcpy(out, key.data + first, key.len - first);
	}
	return 1;
}

int sm2_psi_set_normalizer(SM2_PSI_CTX *ctx, SM2_PSI_NORMALIZER normalize, void *arg)
{
	if (!ctx || !ctx->impl || ctx->impl->state != PSI_INPUT || ctx->impl->count) {
		error_print();
		return -1;
	}
	ctx->impl->normalize = normalize;
	ctx->impl->normalize_arg = normalize ? arg : NULL;
	return 1;
}

int sm2_psi_normalize_batch(SM2_PSI_CTX *ctx, const SM2_PSI_ITEM *items, size_t count, SM2_PSI_ITEM *normalized)
{
	size_t total = 0, offset = 0;
	uint8_t empty;
	for (size_t i = 0; i < count; i++) {
		size_t len = 0;
		if (!items[i].data && items[i].len) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (ctx->impl->normalize(items[i].data, items[i].len, NULL, &len, ctx->impl->normalize_arg) != 1) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (len > SIZE_MAX - total || (ctx->impl->limits.key_bytes && len > ctx->impl->limits.key_bytes)) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		normalized[i].len = len;
		total += len;
	}
	if (total > ctx->impl->normalize_cap) {
		size_t cap = ctx->impl->normalize_cap <= SIZE_MAX / 2 ? ctx->impl->normalize_cap * 2 : total;
		if (cap < total) {
			cap = total;
		}
		uint8_t *buf = realloc(ctx->impl->normalize_buf, cap);
		if (!buf) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		ctx->impl->normalize_buf = buf;
		ctx->impl->normalize_cap = cap;
	}
	for (size_t i = 0; i < count; i++) {
		size_t len = normalized[i].len;
		uint8_t *out = len ? ctx->impl->normalize_buf + offset : &empty;
		if (ctx->impl->normalize(items[i].data, items[i].len, out, &len, ctx->impl->normalize_arg) != 1) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		if (len != normalized[i].len) {
			error_print();
			sm2_psi_abort(ctx);
			return -1;
		}
		normalized[i].data = len ? out : NULL;
		offset += len;
	}
	return 1;
}
