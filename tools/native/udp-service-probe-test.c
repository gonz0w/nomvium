/* SPDX-License-Identifier: BSD-3-Clause */
/* The generated fixture compiles actual added patch fragments and call block. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static unsigned int clocks, traces, writes, calls;
static int trace_failure, write_result;
static unsigned char records[64][128];
static char summary[256];

static int
test_clock(struct timespec *ts)
{
	ts->tv_sec = 0;
	ts->tv_nsec = ++clocks;
	errno = EBUSY;
	return 0;
}

static int
test_trace(const unsigned char *bytes)
{
	if (traces >= 64)
		abort();
	memcpy(records[traces++], bytes, 128);
	errno = EACCES;
	return trace_failure ? -1 : 0;
}

static ssize_t
test_write(const char *bytes, size_t length)
{
	writes++;
	if (length >= sizeof(summary))
		abort();
	memcpy(summary, bytes, length);
	summary[length] = '\0';
	errno = write_result == -2 ? EINTR : EIO;
	return write_result < 0 ? -1 : write_result == 1 ? (ssize_t)length - 1 : (ssize_t)length;
}

#define NV_UDP_CLOCK(ts) test_clock(ts)
#define NV_UDP_TRACE(bytes) test_trace(bytes)
#define NV_UDP_SUMMARY_WRITE(bytes, length) test_write(bytes, length)
/* Generated directly from the reviewed .patch; no parallel core/wrapper copy. */
#include "service-types.inc"
#include "service-implementation.inc"

#define REQUIRE(v) do { if (!(v)) { \
	fprintf(stderr, "line %d: %s\n", __LINE__, #v); exit(1); \
} } while (0)
#define PRESERVE(v) do { errno = EDOM; v; REQUIRE(errno == EDOM); } while (0)

struct serviced_query { uint64_t nv_service; uint32_t nv_case; };
struct comm_point { int unused; };
struct comm_reply { int unused; };
struct delivery {
	int (*cb)(struct comm_point *, void *, int, struct comm_reply *);
	void *cb_arg;
};

static void
deliver(struct serviced_query *sq, struct delivery *p, int error)
{
	struct comm_point *c = NULL;
	struct comm_reply *rep = NULL;
/* The actual changed invocation block from services/outside_network.c. */
#include "service-delivery.inc"
}

static void
reset(const char *mode)
{
	memset(&nv_udp_state, 0, sizeof(nv_udp_state));
	memset(records, 0, sizeof(records));
	clocks = traces = writes = calls = 0;
	trace_failure = write_result = 0;
	PRESERVE(REQUIRE(nv_research_start(mode) == 0));
}

static size_t
question(unsigned char *q, const char *name)
{
	const char *end;
	size_t length = 10, n;
	memset(q, 0, 128);
	q[3] = 1;
	while ((end = strchr(name, '.')) != NULL) {
		n = (size_t)(end - name);
		REQUIRE(n > 0 && n < 64 && length + n + 6 < 128);
		q[length++] = (unsigned char)n;
		memcpy(q + length, name, n);
		length += n;
		name = end + 1;
	}
	REQUIRE(*name == '\0');
	q[length++] = 0;
	q[length++] = 0; q[length++] = 1;
	q[length++] = 0; q[length++] = 1;
	return length;
}

static void
classification(void)
{
	const char *names[] = {"positive.probe.test.", "silent.probe.test.",
	    "wrongid.probe.test.", "badopcode.probe.test."};
	unsigned char q[128];
	size_t i, j, n;
	uint64_t service;
	uint32_t which;
	for (i = 0; i < 4; i++) {
		reset("on"); n = question(q, names[i]);
		PRESERVE(REQUIRE(nv_research_case(q, n) == i + 1));
		for (j = 0; j < n; j++)
			REQUIRE(nv_research_case(q, j) == 0);
		for (j = 10; j < n - 4; j++)
			if (q[j] >= 'a' && q[j] <= 'z') q[j] -= 'a' - 'A';
		REQUIRE(nv_research_case(q, n) == i + 1);
		q[n - 1] = 3; REQUIRE(nv_research_case(q, n) == 0); q[n - 1] = 1;
		q[n - 3] = 28; REQUIRE(nv_research_case(q, n) == 0); q[n - 3] = 1;
		q[10] = 0xc0; REQUIRE(nv_research_case(q, n) == 0);
		q[10] = (unsigned char)(strlen(names[i]) - strlen(".probe.test."));
		q[3] = 2; REQUIRE(nv_research_case(q, n) == 0); q[3] = 1;
		q[0] = 0x80; REQUIRE(nv_research_case(q, n) == 0); q[0] = 0;
		q[0] = 0x08; REQUIRE(nv_research_case(q, n) == 0);
		REQUIRE(nv_research_case(NULL, n) == 0);
		REQUIRE(clocks == 0 && traces == 0 && nv_udp_state.identity == 0);
	}
	reset("on"); n = question(q, "unrelated.probe.test.");
	PRESERVE(nv_research_service_begin(q, n, &service, &which));
	REQUIRE(service == 0 && which == 0 && clocks == 0 && traces == 0);
}

static void
disabled(void)
{
	const char *modes[] = {NULL, "off"};
	unsigned int i;
	uint64_t service;
	uint32_t which;
	struct nv_udp_ticket ticket;
	for (i = 0; i < 2; i++) {
		reset(modes[i]); service = 99; which = 99;
		/* Deliberately unreadable q: disabled mode must not inspect names. */
		PRESERVE(nv_research_service_begin((void *)1, 35, &service, &which));
		REQUIRE(service == 0 && which == 0);
		PRESERVE(ticket = nv_research_delivery_enter(service, which, -2));
		PRESERVE(nv_research_worker_outcome(-2, 8));
		PRESERVE(nv_research_service_end(&service, &which));
		PRESERVE(nv_research_delivery_leave(ticket, -2));
		REQUIRE(clocks == 0 && traces == 0 && nv_udp_state.identity == 0);
		PRESERVE(REQUIRE(nv_research_summary_write() == 0));
		REQUIRE(strcmp(summary, "NV_UDP_SUMMARY 1 1 0 0 0 0 0 0 0 0\n") == 0);
	}
	memset(&nv_udp_state, 0, sizeof(nv_udp_state));
	PRESERVE(REQUIRE(nv_research_start("ON") == -1));
	REQUIRE(nv_udp_state.mode == 0);
}

static void
classification_fuzz(void)
{
	unsigned char q[128];
	uint32_t seed = 0x4e565550u, result;
	size_t i, j, length;
	reset("on");
	for (i = 0; i < 4096; i++) {
		(void)question(q, "positive.probe.test.");
		seed = seed * 1664525u + 1013904223u;
		length = seed % sizeof(q);
		if (i % 2 == 0) {
			for (j = 10; j < sizeof(q); j++) {
				seed = seed * 1664525u + 1013904223u;
				q[j] = (unsigned char)(seed >> 24);
			}
		} else {
			q[seed % sizeof(q)] ^= (unsigned char)(1u << ((seed >> 8) % 8));
		}
		PRESERVE(result = nv_research_case(q, length));
		REQUIRE(result <= 4);
	}
	REQUIRE(clocks == 0 && traces == 0 && nv_udp_state.identity == 0);
}

struct callback_state {
	struct serviced_query *sq;
	struct delivery *p;
	int nested;
};

static int
original_callback(struct comm_point *c, void *arg, int error, struct comm_reply *rep)
{
	struct callback_state *state = arg;
	struct serviced_query child;
	struct delivery next;
	struct callback_state nested;
	unsigned char q[128];
	size_t n;
	(void)c; (void)rep;
	calls++;
	nv_research_worker_outcome(error, error == 0 ? 0 : 8);
	if (state->nested) {
		n = question(q, "silent.probe.test.");
		nv_research_service_begin(q, n, &child.nv_service, &child.nv_case);
		nested.sq = &child; nested.p = &next; nested.nested = 0;
		next.cb = original_callback; next.cb_arg = &nested;
		deliver(&child, &next, -2);
	}
	nv_research_service_end(&state->sq->nv_service, &state->sq->nv_case);
	/* Reuse native query/callback storage before the saved return is emitted. */
	memset(state->sq, 0xff, sizeof(*state->sq));
	memset(state->p, 0xff, sizeof(*state->p));
	errno = ENOENT;
	return -2;
}

static void
lifecycle(int fault)
{
	struct serviced_query sq;
	struct delivery p;
	struct callback_state state = {&sq, &p, !fault};
	unsigned char q[128];
	size_t n;
	reset("on"); n = question(q, "positive.probe.test.");
	PRESERVE(nv_research_service_begin(q, n, &sq.nv_service, &sq.nv_case));
	REQUIRE(sq.nv_service == 1 && sq.nv_case == 1);
	p.cb = original_callback; p.cb_arg = &state;
	trace_failure = fault;
	deliver(&sq, &p, 0);
	REQUIRE(errno == ENOENT && calls == (fault ? 1u : 2u));
	REQUIRE(nv_udp_state.depth == 0);
	if (fault) {
		REQUIRE(nv_udp_summary().emission_faults == 1);
		REQUIRE(nv_udp_summary().last_sequence == 2 && nv_udp_summary().successful_emissions == 1);
		/* Suppressed retirement after a sticky fault must stay honestly live. */
		REQUIRE(nv_udp_summary().live_objects == 1);
	} else {
		REQUIRE(traces == 10 && clocks == 10 && nv_udp_summary().live_objects == 0);
		REQUIRE(nv_udp_summary().successful_emissions == 10);
	}
}

static void
outcomes(void)
{
	unsigned char q[128];
	uint64_t service;
	uint32_t which;
	struct nv_udp_ticket ticket;
	size_t n;
	reset("on"); n = question(q, "badopcode.probe.test.");
	nv_research_service_begin(q, n, &service, &which);
	ticket = nv_research_delivery_enter(service, which, 0);
	PRESERVE(nv_research_worker_outcome(-2, 7));
	nv_research_delivery_leave(ticket, 0);
	ticket = nv_research_delivery_enter(service, which, -2);
	PRESERVE(nv_research_worker_outcome(-2, 8));
	nv_research_delivery_leave(ticket, 0);
	nv_research_service_end(&service, &which);
	REQUIRE(traces == 8 && nv_udp_summary().live_objects == 0);
}

static void
summary_tests(void)
{
	int i;
	reset("on");
	for (i = -2; i <= 1; i++) {
		write_result = i;
		PRESERVE(REQUIRE(nv_research_summary_write() == (i == 0 ? 0 : -1)));
	}
	REQUIRE(writes == 4 && clocks == 0 && traces == 0);
	nv_udp_state.sequence = nv_udp_state.successful = nv_udp_state.live = UINT64_MAX;
	write_result = 0;
	PRESERVE(REQUIRE(nv_research_summary_write() == 0));
	REQUIRE(strlen(summary) < 256 && strstr(summary, "18446744073709551615") != NULL);
}

int
main(int argc, char **argv)
{
	if (argc != 2) return 64;
	if (strcmp(argv[1], "--lifecycle") == 0) {
		lifecycle(0);
		REQUIRE(fwrite(records, 128, traces, stdout) == traces);
		return 0;
	}
	if (strcmp(argv[1], "--outcomes") == 0) {
		outcomes();
		REQUIRE(fwrite(records, 128, traces, stdout) == traces);
		return 0;
	}
	if (strcmp(argv[1], "--selftest") != 0) return 64;
	classification(); classification_fuzz(); disabled(); lifecycle(1); summary_tests();
	REQUIRE(puts("service placement regression checks passed") >= 0);
	return 0;
}
