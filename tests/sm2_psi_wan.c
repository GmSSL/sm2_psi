/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/resource.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// Loopback-only test relay. Each direction has its own delay and serialization clock.
static uint64_t sm2_psi_now(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		perror("clock_gettime");
		exit(1);
	}
	uint64_t ns = (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
	return ns;
}

static int sm2_psi_relay(int in, int out, uint64_t delay)
{
	enum { N = 512 };
	static struct {
		uint8_t data[16384];
		size_t len;
		uint64_t due;
	} q[N];
	uint64_t tail = 0;
	unsigned head = 0, count = 0;
	int eof = 0;
	while (!eof || count) {
		uint64_t now = sm2_psi_now();
		if (count && now >= q[head].due) {
			size_t sent = 0;
			while (sent < q[head].len) {
				ssize_t n = write(out, q[head].data + sent, q[head].len - sent);
				if (n <= 0) return -1;
				sent += (size_t)n;
			}
			head = (head + 1) % N;
			count--;
			continue;
		}
		struct timeval tv;
		fd_set set;
		FD_ZERO(&set);
		if (!eof && count < N) FD_SET(in, &set);
		if (count) {
			uint64_t us = (q[head].due - now + 999) / 1000;
			tv.tv_sec = us / 1000000;
			tv.tv_usec = us % 1000000;
		}
		int ret = select(in+1, &set, NULL, NULL, count ? &tv : NULL);
		if (ret < 0) return -1;
		if (!ret) continue;
		unsigned i = (head + count) % N;
		ssize_t n = read(in, q[i].data, sizeof(q[i].data));
		if (n < 0) return -1;
		if (!n) {
			eof = 1;
			continue;
		}
		now = sm2_psi_now();
		if (tail < now) tail = now;
		tail += 80 * (uint64_t)n; // 100 Mbit/s = 80 ns/byte.
		q[i].len = (size_t)n;
		q[i].due = tail + delay;
		count++;
	}
	shutdown(out, SHUT_WR);
	return 1;
}

// Measure the client including startup, TLS, file I/O and process exit.
static int sm2_psi_measure(char **args)
{
	struct rusage usage;
	int status;
	uint64_t start = sm2_psi_now();
	pid_t pid = fork();
	if (pid < 0) return 1;
	if (!pid) {
		execvp(args[0], args);
		_exit(127);
	}
	if (waitpid(pid, &status, 0) != pid || status != 0) return 1;
	uint64_t end = sm2_psi_now();
	if (getrusage(RUSAGE_CHILDREN, &usage) != 0) return 1;
	double mb = usage.ru_maxrss / 1024.0;
#ifdef __APPLE__
	mb /= 1024;
#endif
	fprintf(stderr, "real %.3f peak_rss_mib %.2f\n", (end-start)/1e9, mb);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc >= 3 && !strcmp(argv[1], "measure")) {
		int ret = sm2_psi_measure(argv + 2);
		return ret;
	}
	if (argc != 3) return 1;
	int port = atoi(argv[1]), rtt = atoi(argv[2]);
	if (port < 1 || port > 65535 || rtt < 0 || rtt > 1000) return 1;
	uint64_t delay = (uint64_t)rtt * 500000;
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(0x7f000001);
	socklen_t len = sizeof(addr);
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	if (listener < 0) return 1;
	if (bind(listener, (struct sockaddr *)&addr, len)) return 1;
	if (listen(listener, 1)) return 1;
	if (getsockname(listener, (struct sockaddr *)&addr, &len)) return 1;
	printf("%u\n", (unsigned)ntohs(addr.sin_port));
	fflush(stdout);
	int a = accept(listener, NULL, NULL);
	close(listener);
	int b = socket(AF_INET, SOCK_STREAM, 0);
	if (a < 0 || b < 0 || a >= FD_SETSIZE || b >= FD_SETSIZE) return 1;
	addr.sin_port = htons((uint16_t)port);
	if (connect(b, (struct sockaddr *)&addr, sizeof(addr))) return 1;
	int yes = 1, status;
	if (setsockopt(a, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes))) return 1;
	if (setsockopt(b, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes))) return 1;
	signal(SIGPIPE, SIG_IGN);
	pid_t pid = fork();
	if (pid < 0) return 1;
	if (!pid) {
		if (sm2_psi_relay(a, b, delay) != 1) _exit(1);
		_exit(0);
	}
	if (sm2_psi_relay(b, a, delay) != 1) {
		kill(pid, SIGTERM);
		waitpid(pid, NULL, 0);
		return 1;
	}
	if (waitpid(pid, &status, 0) != pid || status != 0) return 1;
	return 0;
}
