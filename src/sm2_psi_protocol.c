/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <limits.h>
#include <string.h>
#include <gmssl/error.h>
#include "sm2_psi_local.h"

// PPCA 9 message fields use the published Interconnection Protobuf tags.
// The codec handles only the wire types and messages needed by this profile.
#define ANY_PREFIX "type.googleapis.com/org.interconnection."
// Optional SM2-PSI capability, outside the PPCA handshake fields.
#define PSI_DUPLEX_FIELD 1000

typedef struct {
	uint8_t *out;
	size_t cap;
	size_t len;
} WRITER;

typedef struct {
	const uint8_t *ptr;
	size_t len;
} READER;

typedef struct {
	unsigned number;
	unsigned wire;
	uint64_t value;
	READER bytes;
} FIELD;

static int sm2_psi_put_bytes(WRITER *w, const void *data, size_t len)
{
	if (len > w->cap - w->len) {
		error_print();
		return -1;
	}
	if (len) {
		memcpy(w->out + w->len, data, len);
		w->len += len;
	}
	return 1;
}

static int sm2_psi_put_varint(WRITER *w, uint64_t value)
{
	uint8_t octet;
	do {
		octet = (uint8_t)(value & 127);
		value >>= 7;
		if (value) {
			octet |= 128;
		}
		if (sm2_psi_put_bytes(w, &octet, 1) != 1) {
			error_print();
			return -1;
		}
	} while (value);
	return 1;
}

static int sm2_psi_put_int(WRITER *w, unsigned field, uint64_t value)
{
	if (sm2_psi_put_varint(w, field << 3) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_varint(w, value) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_put_field(WRITER *w, unsigned field, const void *data, size_t len)
{
	if (sm2_psi_put_varint(w, (field << 3) | 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_varint(w, len) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_bytes(w, data, len) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_put_any(WRITER *w, unsigned field, const char *url, const WRITER *value)
{
	uint8_t buf[256];
	WRITER any = {buf, sizeof(buf), 0};
	if (sm2_psi_put_field(&any, 1, url, strlen(url)) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_field(&any, 2, value->out, value->len) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_field(w, field, any.out, any.len) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_get_varint(READER *r, uint64_t *value)
{
	*value = 0;
	for (unsigned shift = 0; ; shift += 7) {
		if (!r->len) {
			error_print();
			return -1;
		}
		uint8_t octet = *r->ptr++;
		r->len--;
		if (shift == 63 && octet > 1) {
			error_print();
			return -1;
		}
		*value |= (uint64_t)(octet & 127) << shift;
		if (!(octet & 128)) {
			break;
		}
	}
	return 1;
}

static int sm2_psi_next_field(READER *r, FIELD *f)
{
	uint64_t tag, len;
	if (!r->len) {
		return 0;
	}
	memset(f, 0, sizeof(*f));
	if (sm2_psi_get_varint(r, &tag) != 1) {
		error_print();
		return -1;
	}
	if (tag < 8) {
		error_print();
		return -1;
	}
	if (tag > UINT32_MAX) {
		error_print();
		return -1;
	}
	f->number = (unsigned)(tag >> 3);
	f->wire = (unsigned)(tag & 7);
	switch (f->wire) {
	case 0:
		if (sm2_psi_get_varint(r, &f->value) != 1) {
			error_print();
			return -1;
		}
		return 1;
	case 1:
		len = 8;
		break;
	case 2:
		if (sm2_psi_get_varint(r, &len) != 1) {
			error_print();
			return -1;
		}
		break;
	case 5:
		len = 4;
		break;
	default:
		error_print();
		return -1;
	}
	if (len > r->len) {
		error_print();
		return -1;
	}
	f->bytes.ptr = r->ptr;
	f->bytes.len = (size_t)len;
	r->ptr += len;
	r->len -= (size_t)len;
	return 1;
}

// Singular fields use the last occurrence, following Protobuf semantics.
static int sm2_psi_field_get(READER r, unsigned number, unsigned wire, FIELD *out)
{
	FIELD f;
	int ret;
	memset(out, 0, sizeof(*out));
	while ((ret = sm2_psi_next_field(&r, &f)) == 1) {
		if (f.number == number && f.wire == wire) {
			*out = f;
		}
	}
	if (ret < 0) {
		error_print();
		return -1;
	}
	if (!out->number) {
		return 0;
	}
	return 1;
}

static int sm2_psi_field_int(READER r, unsigned number, uint64_t value)
{
	FIELD f;
	if (sm2_psi_field_get(r, number, 0, &f) < 0) {
		error_print();
		return -1;
	}
	int matches = f.value == value;
	return matches;
}

static int sm2_psi_list_has(READER r, unsigned number, uint64_t expected)
{
	FIELD f;
	int ret, found = 0;
	while ((ret = sm2_psi_next_field(&r, &f)) == 1) {
		if (f.number != number) {
			continue;
		}
		if (f.wire == 0 && f.value == expected) {
			found = 1;
		}
		if (f.wire == 2) {
			while (f.bytes.len) {
				uint64_t value;
				if (sm2_psi_get_varint(&f.bytes, &value) != 1) {
					error_print();
					return -1;
				}
				found |= value == expected;
			}
		}
	}
	if (ret < 0) {
		error_print();
		return -1;
	}
	return found;
}

static int sm2_psi_has_text(READER r, const char *str)
{
	size_t len = strlen(str);
	int matches = r.len == len && memcmp(r.ptr, str, len) == 0;
	return matches;
}

static int sm2_psi_any_get(READER r, unsigned number, const char *type, READER *value)
{
	FIELD f, url, contents;
	int ret, found = 0;
	while ((ret = sm2_psi_next_field(&r, &f)) == 1) {
		if (f.number != number || f.wire != 2) {
			continue;
		}
		if (sm2_psi_field_get(f.bytes, 1, 2, &url) != 1) {
			error_print();
			return -1;
		}
		// Any permits an arbitrary prefix before the fully qualified name.
		for (size_t i = url.bytes.len; i > 0; i--) {
			if (url.bytes.ptr[i - 1] == '/') {
				url.bytes.ptr += i;
				url.bytes.len -= i;
				break;
			}
		}
		if (sm2_psi_has_text(url.bytes, type)) {
			if (found) {
				error_print();
				return -1;
			}
			if (sm2_psi_field_get(f.bytes, 2, 2, &contents) != 1) {
				error_print();
				return -1;
			}
			*value = contents.bytes;
			found = 1;
		}
	}
	if (ret < 0) {
		error_print();
		return -1;
	}
	return found;
}

static int sm2_psi_encode_suite(WRITER *w)
{
	if (sm2_psi_put_int(w, 1, 2) != 1) { // SM2
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(w, 2, 1) != 1) { // SM3
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(w, 3, 1) != 1) { // Try-and-Increment
		error_print();
		return -1;
	}
	return 1;
}

static int sm2_psi_has_suite(READER r, unsigned number)
{
	FIELD f;
	int ret, found = 0;
	while ((ret = sm2_psi_next_field(&r, &f)) == 1) {
		if (f.number != number || f.wire != 2) {
			continue;
		}
		int match = 1;
		for (unsigned i = 1; i <= 3; i++) {
			int rc = sm2_psi_field_int(f.bytes, i, i == 1 ? 2 : 1);
			if (rc < 0) {
				error_print();
				return -1;
			}
			if (!rc) {
				match = 0;
				break;
			}
		}
		found |= match;
	}
	if (ret < 0) {
		error_print();
		return -1;
	}
	return found;
}

int sm2_psi_put_option(uint8_t *out, size_t *len, unsigned field, uint64_t value)
{
	WRITER w = {out, PSI_PAYLOAD_SIZE, *len};
	if (*len > PSI_PAYLOAD_SIZE) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, field, value) != 1) {
		error_print();
		return -1;
	}
	*len = w.len;
	return 1;
}

int sm2_psi_get_option(const uint8_t *in, size_t len, unsigned field, uint64_t *value)
{
	READER r = {in, len};
	FIELD f;
	int ret = sm2_psi_field_get(r, field, 0, &f);
	if (ret < 0 || (ret && !f.value)) {
		error_print();
		return -1;
	}
	*value = ret ? f.value : 0;
	return 1;
}

int sm2_psi_encode_request(uint8_t *out, size_t *len, size_t count, int duplex)
{
	uint8_t eb[32], ib[32], sb[16];
	WRITER w = {out, PSI_PAYLOAD_SIZE, 0};
	WRITER ecc = {eb, sizeof(eb), 0};
	WRITER io = {ib, sizeof(ib), 0};
	WRITER suite = {sb, sizeof(sb), 0};

	if (sm2_psi_encode_suite(&suite) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&ecc, 1, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_field(&ecc, 2, suite.out, suite.len) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&ecc, 3, 2) != 1) { // X9.62 compressed
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&ecc, 4, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&io, 1, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&io, 2, count) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&io, 3, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 1, 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 2, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 3, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 7, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_any(&w, 8, ANY_PREFIX "EccProtocolProposal", &ecc) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_any(&w, 9, ANY_PREFIX "PsiDataIoProposal", &io) != 1) {
		error_print();
		return -1;
	}
	if (duplex) {
		if (sm2_psi_put_int(&w, PSI_DUPLEX_FIELD, 1) != 1) {
			error_print();
			return -1;
		}
	}
	*len = w.len;
	return 1;
}

int sm2_psi_decode_request(const uint8_t *in, size_t len, uint64_t *count, int *duplex)
{
	READER r = {in, len}, ecc, io;
	FIELD items, exchange;
	if (sm2_psi_field_int(r, 1, 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(r, 2, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_list_has(r, 3, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_list_has(r, 7, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_any_get(r, 8, "org.interconnection.EccProtocolProposal", &ecc) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_any_get(r, 9, "org.interconnection.PsiDataIoProposal", &io) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_list_has(ecc, 1, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_has_suite(ecc, 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_list_has(ecc, 3, 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(ecc, 4, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_list_has(io, 1, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(io, 3, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(io, 2, 0, &items) < 0) {
		error_print();
		return -1;
	}
	if (items.value > INT64_MAX) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(r, PSI_DUPLEX_FIELD, 0, &exchange) < 0) {
		error_print();
		return -1;
	}
	if (exchange.value > 1) {
		error_print();
		return -1;
	}
	*count = items.value;
	*duplex = (int)exchange.value;
	return 1;
}

int sm2_psi_encode_response(uint8_t *out, size_t *len, unsigned error, int duplex)
{
	uint8_t hb[16], eb[32], ib[16], sb[16];
	WRITER w = {out, PSI_PAYLOAD_SIZE, 0};
	WRITER header = {hb, sizeof(hb), 0};
	WRITER ecc = {eb, sizeof(eb), 0};
	WRITER io = {ib, sizeof(ib), 0};
	WRITER suite = {sb, sizeof(sb), 0};
	if (sm2_psi_put_int(&header, 1, error) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_field(&w, 1, header.out, header.len) != 1) {
		error_print();
		return -1;
	}
	if (!error) {
		if (sm2_psi_encode_suite(&suite) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&ecc, 1, 1) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_field(&ecc, 2, suite.out, suite.len) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&ecc, 3, 2) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&ecc, 4, 128) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&io, 1, 1) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&io, 2, 1) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&w, 2, 1) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_int(&w, 6, 1) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_any(&w, 7, ANY_PREFIX "EccProtocolResult", &ecc) != 1) {
			error_print();
			return -1;
		}
		if (sm2_psi_put_any(&w, 8, ANY_PREFIX "PsiDataIoResult", &io) != 1) {
			error_print();
			return -1;
		}
		if (duplex) {
			if (sm2_psi_put_int(&w, PSI_DUPLEX_FIELD, 1) != 1) {
				error_print();
				return -1;
			}
		}
	}
	*len = w.len;
	return 1;
}

int sm2_psi_decode_response(const uint8_t *in, size_t len, unsigned *error, int *duplex)
{
	READER r = {in, len}, ecc, io;
	FIELD header, code, suite, exchange;
	if (sm2_psi_field_get(r, 1, 2, &header) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(header.bytes, 1, 0, &code) < 0) {
		error_print();
		return -1;
	}
	if (code.value > INT32_MAX) {
		error_print();
		return -1;
	}
	*error = (unsigned)code.value;
	*duplex = 0;
	if (*error) {
		return 1;
	}
	if (sm2_psi_field_int(r, 2, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_list_has(r, 6, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_any_get(r, 7, "org.interconnection.EccProtocolResult", &ecc) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_any_get(r, 8, "org.interconnection.PsiDataIoResult", &io) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(ecc, 1, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(ecc, 2, 2, &suite) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(suite.bytes, 1, 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(suite.bytes, 2, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(suite.bytes, 3, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(ecc, 3, 2) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(ecc, 4, 128) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(io, 1, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_int(io, 2, 1) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(r, PSI_DUPLEX_FIELD, 0, &exchange) < 0) {
		error_print();
		return -1;
	}
	if (exchange.value > 1) {
		error_print();
		return -1;
	}
	*duplex = (int)exchange.value;
	return 1;
}

int sm2_psi_encode_batch(uint8_t *out, size_t *len, int dual, const PSI_BATCH *batch)
{
	const char *type = dual ? "dual.enc" : "enc";
	size_t width = dual ? PSI_TOKEN_SIZE : PSI_POINT_SIZE;
	WRITER w = {out, PSI_PAYLOAD_SIZE, 0};
	if (batch->count > PSI_BATCH_ITEMS || batch->index > INT32_MAX || (!batch->last && !batch->count)) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_field(&w, 1, type, strlen(type)) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 3, batch->index) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 4, batch->last != 0) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_int(&w, 6, batch->count) != 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_put_field(&w, 7, batch->data, batch->count * width) != 1) {
		error_print();
		return -1;
	}
	*len = w.len;
	return 1;
}

int sm2_psi_decode_batch(const uint8_t *in, size_t len, int dual, PSI_BATCH *batch)
{
	READER r = {in, len};
	FIELD type, index, last, count, data;
	size_t width = dual ? PSI_TOKEN_SIZE : PSI_POINT_SIZE;
	if (sm2_psi_field_get(r, 1, 2, &type) != 1) {
		error_print();
		return -1;
	}
	if (!sm2_psi_has_text(type.bytes, dual ? "dual.enc" : "enc")) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(r, 3, 0, &index) < 0) {
		error_print();
		return -1;
	}
	if (index.value > INT32_MAX) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(r, 4, 0, &last) < 0) {
		error_print();
		return -1;
	}
	if (last.value > 1) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(r, 6, 0, &count) < 0) {
		error_print();
		return -1;
	}
	if (count.value > PSI_PAYLOAD_SIZE / width) {
		error_print();
		return -1;
	}
	if (sm2_psi_field_get(r, 7, 2, &data) < 0) {
		error_print();
		return -1;
	}
	if (count.value * width != data.bytes.len) {
		error_print();
		return -1;
	}
	if (!count.value && !last.value) {
		error_print();
		return -1;
	}
	batch->index = (uint32_t)index.value;
	batch->last = (int)last.value;
	batch->count = (size_t)count.value;
	batch->data = data.bytes.ptr;
	return 1;
}
