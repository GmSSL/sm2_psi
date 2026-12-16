/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include "sm2_psi_local.h"

#define NS_PER_SEC UINT64_C(1000000000)

static int sm2_psi_wait(tls_socket_t sock, int writing, uint64_t deadline)
{
#ifndef _WIN32
	if (sock < 0 || sock >= FD_SETSIZE) {
		error_print();
		return -1;
	}
#endif
	for (;;) {
		fd_set ready, except;
		struct timeval tv;
		uint64_t now = sm2_psi_time_now();
		if (!now || now >= deadline) {
			error_print();
			return -1;
		}
		uint64_t us = (deadline - now + 999) / 1000;
		tv.tv_sec = (long)(us / 1000000);
		tv.tv_usec = (long)(us % 1000000);
		FD_ZERO(&ready);
		FD_SET(sock, &ready);
		except = ready;
		int ret = select((int)sock + 1, writing ? NULL : &ready, writing ? &ready : NULL, &except, &tv);
		if (ret > 0) {
			return 1;
		}
#ifndef _WIN32
		if (ret < 0 && errno == EINTR) {
			continue;
		}
#endif
		error_print();
		return -1;
	}
}

int sm2_psi_connect_socket(tls_socket_t sock, const struct sockaddr_in *addr, unsigned seconds)
{
	int err = 0;
	tls_socklen_t len = sizeof(err);
	if (!seconds) {
		int ret = tls_socket_connect(sock, addr);
		return ret;
	}
	if (tls_socket_set_nonblocking(sock, 1) != 1) {
		error_print();
		return -1;
	}
	if (connect(sock, (const struct sockaddr *)addr, sizeof(*addr)) != 0) {
		err = tls_socket_get_error();
#ifdef _WIN32
		if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
#else
		if (err != EINPROGRESS) {
#endif
			error_print();
			return -1;
		}
		if (sm2_psi_wait(sock, 1, sm2_psi_time_now() + NS_PER_SEC * seconds) != 1) {
			error_print();
			return -1;
		}
		if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (void *)&err, &len) != 0 || err) {
			error_print();
			return -1;
		}
	}
	if (tls_socket_set_nonblocking(sock, 0) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

// Resume the same GmSSL operation after readiness, preserving partial TLS records.
int sm2_psi_io(SM2_PSI_CTX *ctx, int op, uint8_t *data, size_t len, size_t *n)
{
	struct sm2_psi_ctx_st *c = ctx->impl;
	uint64_t deadline = c->deadline;
	if (c->io_timeout) {
		uint64_t end = sm2_psi_time_now() + NS_PER_SEC * c->io_timeout;
		if (!deadline || end < deadline) {
			deadline = end;
		}
	}
	for (;;) {
		int ret;
		if (deadline && sm2_psi_time_now() >= deadline) {
			error_print();
			return -1;
		}
		switch (op) {
		case PSI_HANDSHAKE: ret = tls_do_handshake(&c->tls); break;
		case PSI_SEND: ret = tls_send(&c->tls, data, len, n); break;
		case PSI_RECV: ret = tls_recv(&c->tls, data, len, n); break;
		case PSI_SHUTDOWN: ret = tls_shutdown(&c->tls); break;
		default:
			error_print();
			return -1;
		}
		if (ret == 1) {
			return 1;
		}
		if (!deadline || (ret != TLS_ERROR_SEND_AGAIN && ret != TLS_ERROR_RECV_AGAIN)) {
			error_print();
			return -1;
		}
		if (sm2_psi_wait(c->sock, ret == TLS_ERROR_SEND_AGAIN, deadline) != 1) {
			error_print();
			return -1;
		}
	}
}
