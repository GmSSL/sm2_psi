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
#include <gmssl/rand.h>
#include <gmssl/error.h>
#include "sm2_psi_local.h"

// A separate byte tag rejects most misses without loading the 16-byte slot.
static uint64_t sm2_psi_token_hash(const PSI_TABLE *table, const PSI_TOKEN *token)
{
	uint64_t lo, hi;
	memcpy(&lo, token->bytes, sizeof(lo));
	memcpy(&hi, token->bytes + sizeof(lo), sizeof(hi));
	lo ^= hi + table->hash_seed;
	lo ^= lo >> 30;
	lo *= UINT64_C(0xbf58476d1ce4e5b9);
	lo ^= lo >> 27;
	lo *= UINT64_C(0x94d049bb133111eb);
	lo ^= lo >> 31;
	return lo;
}

static size_t sm2_psi_find_slot(const PSI_TABLE *table, const PSI_TOKEN *token, uint8_t *tag)
{
	uint64_t hash = sm2_psi_token_hash(table, token);
	size_t pos = (size_t)hash & (table->cap - 1);
	*tag = (uint8_t)((hash >> 57) | 0x80);
	while (table->tags[pos]) {
		if (table->tags[pos] == *tag && memcmp(table->slots[pos].bytes, token->bytes, PSI_TOKEN_SIZE) == 0) {
			break;
		}
		pos = (pos + 1) & (table->cap - 1);
	}
	return pos;
}

static int sm2_psi_grow(PSI_TABLE *table)
{
	PSI_TABLE next = {0};
	if (table->cap > SIZE_MAX / sizeof(PSI_TOKEN) / 2) {
		error_print();
		return -1;
	}
	next.cap = table->cap ? table->cap * 2 : 1024;
	next.max_bytes = table->max_bytes;
	// Include the old array while rehashing.
	if (next.max_bytes && next.cap + table->cap > next.max_bytes / (sizeof(PSI_TOKEN) + 1)) {
		error_print();
		return -1;
	}
	next.hash_seed = table->hash_seed;
	if (!table->cap && rand_bytes((uint8_t *)&next.hash_seed, sizeof(next.hash_seed)) != 1) {
		error_print();
		return -1;
	}
	next.slots = malloc(next.cap * sizeof(*next.slots));
	if (!next.slots) {
		error_print();
		return -1;
	}
	next.tags = calloc(next.cap, sizeof(*next.tags));
	if (!next.tags) {
		error_print();
		sm2_psi_table_cleanup(&next);
		return -1;
	}
	for (size_t i = 0; i < table->cap; i++) {
		if (table->tags[i]) {
			uint8_t tag;
			size_t pos = sm2_psi_find_slot(&next, &table->slots[i], &tag);
			next.slots[pos] = table->slots[i];
			next.tags[pos] = tag;
		}
	}
	next.used = table->used;
	sm2_psi_table_cleanup(table);
	*table = next;
	return 1;
}

int sm2_psi_table_insert(PSI_TABLE *table, const PSI_TOKEN *token)
{
	uint8_t tag;
	size_t pos;

	if (!table->cap && sm2_psi_grow(table) != 1) {
		error_print();
		return -1;
	}
	pos = sm2_psi_find_slot(table, token, &tag);
	if (table->tags[pos]) {
		return 1;
	}
	if (table->used == table->cap - table->cap / 4) {
		if (sm2_psi_grow(table) != 1) {
			error_print();
			return -1;
		}
		pos = sm2_psi_find_slot(table, token, &tag);
	}
	table->slots[pos] = *token;
	table->tags[pos] = tag;
	table->used++;
	return 1;
}

int sm2_psi_table_contains(const PSI_TABLE *table, const PSI_TOKEN *token)
{
	uint8_t tag;
	if (!table->cap) {
		return 0;
	}
	size_t pos = sm2_psi_find_slot(table, token, &tag);
	if (!table->tags[pos]) {
		return 0;
	}
	return 1;
}

void sm2_psi_table_cleanup(PSI_TABLE *table)
{
	free(table->slots);
	free(table->tags);
	memset(table, 0, sizeof(*table));
}
