/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#elif !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <string.h>
#include "sm2_psi_local.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

uint64_t sm2_psi_time_now(void)
{
#ifdef _WIN32
	LARGE_INTEGER counter, frequency;
	if (!QueryPerformanceCounter(&counter)) {
		error_print();
		return 0;
	}
	if (!QueryPerformanceFrequency(&frequency)) {
		error_print();
		return 0;
	}
	uint64_t ns = (uint64_t)((long double)counter.QuadPart * 1000000000.0L / frequency.QuadPart);
	return ns;
#else
	struct timespec ts;
#ifdef __APPLE__
	const clockid_t clock_id = CLOCK_MONOTONIC_RAW;
#else
	const clockid_t clock_id = CLOCK_MONOTONIC;
#endif
	if (clock_gettime(clock_id, &ts) != 0) {
		error_print();
		return 0;
	}
	uint64_t ns = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
	return ns;
#endif
}

#ifdef SM2_PSI_ENABLE_TIMING
void sm2_psi_time_accumulate(uint64_t *sum, int *error, uint64_t start)
{
	uint64_t end = sm2_psi_time_now();
	if (!start || end < start) {
		*error = 1;
		return;
	}
	*sum += end - start;
}
#endif

int sm2_psi_get_timing(const SM2_PSI_CTX *ctx, SM2_PSI_TIMING *timing)
{
	if (!ctx || !ctx->impl || !timing || ctx->impl->state != PSI_DONE) {
		error_print();
		return -1;
	}
#ifdef SM2_PSI_ENABLE_TIMING
	if (ctx->impl->timing_error) {
		error_print();
		return -1;
	}
	*timing = ctx->impl->timing;
	timing->local_items = ctx->impl->count;
	timing->unique_items = ctx->impl->unique;
	timing->temp_bytes = ctx->impl->temp_bytes;
	timing->window = ctx->impl->window;
	timing->sliding = ctx->impl->sliding;
	return 1;
#else
	memset(timing, 0, sizeof(*timing));
	return 0;
#endif
}
