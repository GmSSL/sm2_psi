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

typedef struct {
	char *data;
	size_t len;
	size_t cap;
	size_t limit;
} CSV_BUFFER;

enum { CSV_ERROR = -1, CSV_MISSING_COLUMN = -2 };
#define CSV_BATCH_KEY_BYTES (1024 * 1024)
#define CSV_RETAIN_KEY_CAP 4096

static int sm2_psi_reserve(CSV_BUFFER *buf, size_t need)
{
	size_t cap = buf->cap ? buf->cap : 256;
	char *data;
	if (need <= buf->cap) {
		return 1;
	}
	while (cap < need) {
		cap = cap <= SIZE_MAX / 2 ? cap * 2 : need;
	}
	if (!(data = realloc(buf->data, cap))) {
		error_print();
		return -1;
	}
	buf->cap = cap;
	buf->data = data;
	return 1;
}

static int sm2_psi_append(CSV_BUFFER *buf, int ch)
{
	if (buf->len >= buf->limit) {
		error_print();
		return -1;
	}
	if (sm2_psi_reserve(buf, buf->len + 1) != 1) {
		error_print();
		return -1;
	}
	buf->data[buf->len++] = (char)ch;
	return 1;
}

static int sm2_psi_read_text_line(FILE *in, CSV_BUFFER *row)
{
	int ch = fgetc(in);
	row->len = 0;
	if (ch == EOF) {
		if (ferror(in)) {
			error_print();
			return CSV_ERROR;
		}
		return 0;
	}
	while (ch != EOF && ch != '\n') {
		int next = fgetc(in);
		if (ch == '\r' && next == '\n') {
			break;
		}
		if (sm2_psi_append(row, ch) != 1) {
			error_print();
			return CSV_ERROR;
		}
		ch = next;
	}
	if (ferror(in)) {
		error_print();
		return CSV_ERROR;
	}
	return 1;
}

static int sm2_psi_read_csv_row(FILE *in, CSV_BUFFER *row, CSV_BUFFER *key, size_t column)
{
	int ch = fgetc(in);
	size_t field = 1;
	row->len = 0;
	key->len = 0;
	if (ch == EOF) {
		if (ferror(in)) {
			error_print();
			return CSV_ERROR;
		}
		return 0;
	}
	for (;;) {
		int selected = field == column;
		if (ch == '"') {
			if (sm2_psi_append(row, ch) != 1) {
				error_print();
				return -1;
			}
			for (;;) {
				ch = fgetc(in);
				if (ch == EOF) {
					error_print();
					return -1;
				}
				if (ch == 0) {
					error_print();
					return -1;
				}
				if (sm2_psi_append(row, ch) != 1) {
					error_print();
					return -1;
				}
				if (ch == '"') {
					ch = fgetc(in);
					if (ch != '"') {
						break;
					}
					if (sm2_psi_append(row, ch) != 1) {
						error_print();
						return -1;
					}
				}
				if (selected && sm2_psi_append(key, ch) != 1) {
					error_print();
					return -1;
				}
			}
		} else {
			while (ch != EOF && ch != ',' && ch != '\n' && ch != '\r') {
				if (!ch) {
					error_print();
					return -1;
				}
				if (ch == '"') {
					error_print();
					return -1;
				}
				if (sm2_psi_append(row, ch) != 1) {
					error_print();
					return -1;
				}
				if (selected && sm2_psi_append(key, ch) != 1) {
					error_print();
					return -1;
				}
				ch = fgetc(in);
			}
		}
		if (ch == ',') {
			if (sm2_psi_append(row, ch) != 1) {
				error_print();
				return -1;
			}
			field++;
			ch = fgetc(in);
			continue;
		}
		if (ch == '\r') {
			ch = fgetc(in);
			if (ch != EOF && ch != '\n' && ungetc(ch, in) == EOF) {
				error_print();
				return -1;
			}
		} else if (ch != EOF && ch != '\n') {
			error_print();
			return -1;
		}
		if (ferror(in)) {
			error_print();
			return CSV_ERROR;
		}
		if (field < column) {
			error_print();
			return CSV_MISSING_COLUMN;
		}
		return 1;
	}
}

static int sm2_psi_import_csv(SM2_PSI_CTX *ctx, FILE *in, int has_header, size_t column, CSV_BUFFER *row, CSV_BUFFER *keys)
{
	SM2_PSI_ITEM items[PSI_INPUT_BATCH_ITEMS];
	size_t count = 0, key_bytes = 0;
	int ret;
	const size_t batch_limit = PSI_INPUT_BATCH_ITEMS;
	for (;;) {
		CSV_BUFFER *key = &keys[count];
		CSV_BUFFER *record = column ? row : key;
		const SM2_PSI_LIMITS *limits = &ctx->impl->limits;
		key->limit = limits->key_bytes ? limits->key_bytes : SIZE_MAX;
		row->limit = SIZE_MAX;
		if (limits->row_bytes && limits->row_bytes < record->limit) {
			record->limit = limits->row_bytes;
		}
		if (limits->input_bytes) {
			uint64_t remaining = limits->input_bytes - ctx->impl->input_bytes;
			if (remaining < record->limit) {
				record->limit = (size_t)remaining;
			}
		}
		ret = column ? sm2_psi_read_csv_row(in, record, key, column) : sm2_psi_read_text_line(in, record);
		if (ret < 0) {
			error_print();
			return ret;
		}
		if (!ret) {
			break;
		}
		if (sm2_psi_account_input(ctx, record->len) != 1) {
			error_print();
			return -1;
		}
		if (has_header) {
			has_header = 0;
			if (ctx->impl->client && !ctx->impl->csv_header_seen
				&& (!ctx->impl->output_only || ctx->impl->output == SM2_PSI_CSV_ROWS)) {
				ctx->impl->header = record->data;
				ctx->impl->headerlen = record->len;
				ctx->impl->csv_header_seen = 1;
				memset(record, 0, sizeof(*record));
			}
			continue;
		}
		if (count >= ctx->impl->max_items - ctx->impl->count) {
			error_print();
			return -1;
		}
		items[count].data = (const uint8_t *)key->data;
		items[count].len = key->len;
		if (sm2_psi_store_row(ctx, &items[count], record->data, record->len) != 1) {
			error_print();
			return -1;
		}
		count++;
		if (count == batch_limit || key->len >= CSV_BATCH_KEY_BYTES - key_bytes) {
			if (sm2_psi_add_batch(ctx, items, count) != 1) {
				error_print();
				return -1;
			}
			for (size_t i = 0; i < count; i++) {
				if (keys[i].cap > CSV_RETAIN_KEY_CAP) {
					free(keys[i].data);
					memset(&keys[i], 0, sizeof(keys[i]));
				}
			}
			count = 0;
			key_bytes = 0;
		} else {
			key_bytes += key->len;
		}
	}
	if (count && sm2_psi_add_batch(ctx, items, count) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

int sm2_psi_add_csv_column(SM2_PSI_CTX *ctx, FILE *in, int has_header, size_t column)
{
	CSV_BUFFER row = {0}, keys[PSI_INPUT_BATCH_ITEMS] = {{0}};
	const size_t batch_limit = PSI_INPUT_BATCH_ITEMS;
	int ret;

	if (!ctx || !ctx->impl || ctx->impl->state != PSI_INPUT || !in) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_START(start);
	ret = sm2_psi_import_csv(ctx, in, has_header, column, &row, keys);
	free(row.data);
	for (size_t i = 0; i < batch_limit; i++) {
		free(keys[i].data);
	}
	if (ret < 0) {
		error_print();
		sm2_psi_abort(ctx);
		return -1;
	}
	PSI_TIME_END(ctx, input_ns, start);
	return 1;
}

int sm2_psi_add_csv(SM2_PSI_CTX *ctx, FILE *in, int has_header)
{
	if (sm2_psi_add_csv_column(ctx, in, has_header, 1) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_write_line(FILE *out, const void *data, size_t len)
{
	if (len && fwrite(data, 1, len, out) != len) {
		error_print();
		return -1;
	}
	if (fputc('\n', out) == EOF) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_write_key(FILE *out, const CSV_BUFFER *key, int matched)
{
	int quote = 0;
	if (key->len && memchr(key->data, 0, key->len)) {
		error_print();
		return -1;
	}
	for (size_t i = 0; i < key->len; i++) {
		quote |= key->data[i] == '"' || key->data[i] == ',' || key->data[i] == '\r' || key->data[i] == '\n';
	}
	if (quote && fputc('"', out) == EOF) {
		error_print();
		return -1;
	}
	for (size_t i = 0; i < key->len; i++) {
		if (quote && key->data[i] == '"' && fputc('"', out) == EOF) {
			error_print();
			return -1;
		}
		if (fputc((unsigned char)key->data[i], out) == EOF) {
			error_print();
			return -1;
		}
	}
	if (quote && fputc('"', out) == EOF) {
		error_print();
		return -1;
	}
	if (fputs(matched ? ",true\n" : ",false\n", out) == EOF) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_read_bytes(FILE *in, CSV_BUFFER *buf, size_t len)
{
	buf->len = len;
	if (!len) {
		return 1;
	}
	if (sm2_psi_reserve(buf, len) != 1) {
		error_print();
		return -1;
	}
	if (fread(buf->data, 1, len, in) != len) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_transfer_bytes(FILE *in, FILE *out, size_t len)
{
	uint8_t buf[4096];
	while (len) {
		size_t chunk = len < sizeof(buf) ? len : sizeof(buf);
		if (fread(buf, 1, chunk, in) != chunk) {
			error_print();
			return -1;
		}
		if (out && fwrite(buf, 1, chunk, out) != chunk) {
			error_print();
			return -1;
		}
		len -= chunk;
	}
	return 1;
}

int sm2_psi_write_csv(SM2_PSI_CTX *ctx, FILE *out, SM2_PSI_CSV_FORMAT format)
{
	CSV_BUFFER key = {0};
	if (!ctx || !ctx->impl || !ctx->impl->client || ctx->impl->state != PSI_DONE || !out
		|| (format != SM2_PSI_CSV_ROWS && format != SM2_PSI_CSV_INDEX && format != SM2_PSI_CSV_KEY)
		|| (ctx->impl->output_only && format != SM2_PSI_CSV_INDEX && format != ctx->impl->output)
		|| (format == SM2_PSI_CSV_ROWS && ctx->impl->raw_items)) {
		error_print();
		return -1;
	}
	PSI_TIME_START(start);
	if (format == SM2_PSI_CSV_INDEX) {
		if (fputs("index,matched\n", out) == EOF) {
			error_print();
			return -1;
		}
		for (size_t i = 0; i < ctx->impl->count; i++) {
			if (fprintf(out, "%zu,%s\n", i, sm2_psi_matched(ctx, i) ? "true" : "false") < 0) {
				error_print();
				return -1;
			}
		}
	} else {
		if (fseek(ctx->impl->rows, 0, SEEK_SET) != 0) {
			error_print();
			return -1;
		}
		if (format == SM2_PSI_CSV_KEY && fputs("key,matched\n", out) == EOF) {
			error_print();
			return -1;
		}
		if (format == SM2_PSI_CSV_ROWS && ctx->impl->csv_header_seen
			&& sm2_psi_write_line(out, ctx->impl->header, ctx->impl->headerlen) != 1) {
			error_print();
			return -1;
		}
		for (size_t i = 0; i < ctx->impl->count; i++) {
			size_t lens[2];
			int matched = sm2_psi_matched(ctx, i);
			size_t offset = ctx->impl->output_only && format == SM2_PSI_CSV_ROWS;
			size_t bytes = ctx->impl->output_only ? sizeof(size_t) : sizeof(lens);
			lens[0] = lens[1] = 0;
			if (fread(lens + offset, bytes, 1, ctx->impl->rows) != 1) {
				error_print();
				free(key.data);
				return -1;
			}
			if (format == SM2_PSI_CSV_KEY) {
				if (sm2_psi_read_bytes(ctx->impl->rows, &key, lens[0]) != 1) {
					error_print();
					free(key.data);
					return -1;
				}
				if (sm2_psi_transfer_bytes(ctx->impl->rows, NULL, lens[1]) != 1) {
					error_print();
					free(key.data);
					return -1;
				}
				if (sm2_psi_write_key(out, &key, matched) != 1) {
					error_print();
					free(key.data);
					return -1;
				}
			} else {
				if (sm2_psi_transfer_bytes(ctx->impl->rows, NULL, lens[0]) != 1) {
					error_print();
					return -1;
				}
				if (sm2_psi_transfer_bytes(ctx->impl->rows, matched ? out : NULL, lens[1]) != 1) {
					error_print();
					return -1;
				}
				if (matched && fputc('\n', out) == EOF) {
					error_print();
					return -1;
				}
			}
		}
	}
	free(key.data);
	if (fflush(out) != 0) {
		error_print();
		return -1;
	}
	PSI_TIME_END(ctx, output_ns, start);
	return 1;
}
