/* SPDX-License-Identifier: BSD-3-Clause */
/* Portable injected tests. No native tracing, resolver or support claim. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static unsigned int clock_calls, trace_calls;
static int clock_fail, trace_fail;
static struct timespec sample;
static unsigned char last[128], first[128];

static int
fake_clock(struct timespec *ts)
{
	clock_calls++;
	errno = ENOTTY;
	if (clock_fail)
		return -1;
	*ts = sample;
	sample.tv_nsec++;
	return 0;
}

static int
fake_trace(const unsigned char *bytes)
{
	trace_calls++;
	memcpy(last, bytes, sizeof(last));
	if (trace_calls == 1)
		memcpy(first, bytes, sizeof(first));
	errno = EACCES; /* Deliberately clobber errno on success too. */
	return trace_fail ? -1 : 0;
}

#define NV_UDP_CLOCK(ts) fake_clock(ts)
#define NV_UDP_TRACE(bytes) fake_trace(bytes)
/* Probe-only heap/file/format calls must fail compilation, not quietly log. */
#undef malloc
#undef calloc
#undef realloc
#undef free
#undef strdup
#undef fopen
#undef open
#undef read
#undef write
#undef printf
#undef fprintf
#undef snprintf
#undef dprintf
#undef puts
#undef fwrite
#undef fflush
#define malloc(...) nv_udp_forbidden_heap_operation()
#define calloc(...) nv_udp_forbidden_heap_operation()
#define realloc(...) nv_udp_forbidden_heap_operation()
#define free(...) nv_udp_forbidden_heap_operation()
#define strdup(...) nv_udp_forbidden_heap_operation()
#define fopen(...) nv_udp_forbidden_io_operation()
#define open(...) nv_udp_forbidden_io_operation()
#define read(...) nv_udp_forbidden_io_operation()
#define write(...) nv_udp_forbidden_io_operation()
#define printf(...) nv_udp_forbidden_io_operation()
#define fprintf(...) nv_udp_forbidden_io_operation()
#define snprintf(...) nv_udp_forbidden_io_operation()
#define dprintf(...) nv_udp_forbidden_io_operation()
#define puts(...) nv_udp_forbidden_io_operation()
#define fwrite(...) nv_udp_forbidden_io_operation()
#define fflush(...) nv_udp_forbidden_io_operation()
#include "udp-probe-emitter.h"
#undef malloc
#undef calloc
#undef realloc
#undef free
#undef strdup
#undef fopen
#undef open
#undef read
#undef write
#undef printf
#undef fprintf
#undef snprintf
#undef dprintf
#undef puts
#undef fwrite
#undef fflush

#define REQUIRE(value) do { \
	if (!(value)) { \
		fprintf(stderr, "line %d: %s\n", __LINE__, #value); \
		exit(1); \
	} \
} while (0)
#define PRESERVE(expression) do { \
	errno = EDOM; \
	expression; \
	REQUIRE(errno == EDOM); \
} while (0)

static void
reset(void)
{
	/* White-box reset belongs only to this separate executable, never resolver. */
	memset(&nv_udp_state, 0, sizeof(nv_udp_state));
	clock_calls = trace_calls = 0;
	clock_fail = trace_fail = 0;
	sample.tv_sec = 0;
	sample.tv_nsec = 123;
}

static struct nv_udp_record
record(void)
{
	struct nv_udp_record r;
	memset(&r, 0, sizeof(r));
	r.event = 1;
	r.service = 1;
	r.fd = -1;
	r.case_id = 1;
	return r;
}

static void
latch_tests(void)
{
	struct nv_udp_summary s;
	struct nv_udp_ticket ticket;
	struct nv_udp_record r;
	uint64_t arm = 99;
	uint32_t attempt = 99;
	const char *values[] = {NULL, "off"};
	unsigned int i;
	reset();
	PRESERVE(REQUIRE(nv_udp_summary().mode == 0));
	PRESERVE(REQUIRE(nv_udp_start("ON") == -1));
	REQUIRE(nv_udp_summary().mode == 0 && clock_calls == 0 && trace_calls == 0);
	for (i = 0; i < sizeof(values)/sizeof(values[0]); i++) {
		reset();
		PRESERVE(REQUIRE(nv_udp_start(values[i]) == 0));
		PRESERVE(nv_udp_emit(NULL));
		PRESERVE(REQUIRE(nv_udp_id() == 0));
		PRESERVE(REQUIRE(nv_udp_object_begin() == 0));
		PRESERVE(nv_udp_object_end(UINT64_MAX));
		PRESERVE(REQUIRE(nv_udp_arm(NULL) == 0));
		PRESERVE(REQUIRE(nv_udp_attempt(NULL) == 0));
		PRESERVE(REQUIRE(nv_udp_arm(&arm) == 0));
		PRESERVE(REQUIRE(nv_udp_attempt(&attempt) == 0));
		PRESERVE(ticket = nv_udp_enter(NULL));
		PRESERVE(nv_udp_leave(ticket, -2));
		PRESERVE(r = nv_udp_context());
		PRESERVE(s = nv_udp_summary());
		REQUIRE(!ticket.valid && r.callback == 0 && r.fd == -1);
		REQUIRE(s.mode == 1 && s.last_sequence == 0 && s.successful_emissions == 0);
		REQUIRE(s.clock_faults == 0 && s.emission_faults == 0 && s.identity_faults == 0 && s.stack_faults == 0 && s.cap_faults == 0 && s.live_objects == 0);
		REQUIRE(clock_calls == 0 && trace_calls == 0 && arm == 99 && attempt == 99);
		PRESERVE(REQUIRE(nv_udp_start("on") == -1));
		REQUIRE(nv_udp_summary().mode == 1 && nv_udp_summary().identity_faults == 1);
	}
}

static void
identity_tests(void)
{
	uint64_t a, b, arm = 0;
	uint32_t attempt = 0;
	reset();
	REQUIRE(nv_udp_start("on") == 0);
	PRESERVE(a = nv_udp_object_begin());
	PRESERVE(b = nv_udp_id());
	REQUIRE(a == 1 && b == 2 && nv_udp_summary().live_objects == 1);
	PRESERVE(REQUIRE(nv_udp_arm(&arm) == 1));
	PRESERVE(REQUIRE(nv_udp_arm(&arm) == 2));
	PRESERVE(REQUIRE(nv_udp_attempt(&attempt) == 1));
	PRESERVE(REQUIRE(nv_udp_attempt(&attempt) == 2));
	PRESERVE(nv_udp_object_end(a));
	REQUIRE(nv_udp_summary().live_objects == 0);
	PRESERVE(nv_udp_object_end(a));
	REQUIRE(nv_udp_summary().identity_faults == 1 && nv_udp_summary().live_objects == 0);
	reset();
	REQUIRE(nv_udp_start("on") == 0);
	nv_udp_state.identity = UINT64_MAX - 1;
	PRESERVE(REQUIRE(nv_udp_id() == UINT64_MAX));
	PRESERVE(REQUIRE(nv_udp_id() == 0));
	REQUIRE(nv_udp_summary().identity_faults == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	arm = UINT64_MAX;
	PRESERVE(REQUIRE(nv_udp_arm(&arm) == 0));
	REQUIRE(arm == UINT64_MAX && nv_udp_summary().identity_faults == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	attempt = UINT32_MAX;
	PRESERVE(REQUIRE(nv_udp_attempt(&attempt) == 0));
	REQUIRE(attempt == UINT32_MAX && nv_udp_summary().identity_faults == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	nv_udp_state.live = UINT64_MAX;
	PRESERVE(REQUIRE(nv_udp_object_begin() == 0));
	REQUIRE(nv_udp_summary().identity_faults == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	PRESERVE(nv_udp_object_end(99));
	REQUIRE(nv_udp_summary().identity_faults == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	nv_udp_state.live = UINT64_MAX; nv_udp_state.depth = 1;
	PRESERVE(REQUIRE(nv_udp_summary().live_objects == UINT64_MAX));
	nv_udp_state.depth = 0;
	REQUIRE(nv_udp_summary().identity_faults == 1 && !nv_udp_running());
}

static void
emission_tests(void)
{
	struct nv_udp_record r = record();
	struct nv_udp_summary s;
	unsigned int i;
	reset(); REQUIRE(nv_udp_start("on") == 0);
	PRESERVE(nv_udp_emit(&r));
	sample.tv_nsec = 123; /* Equal finite-resolution samples are allowed. */
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(nv_udp_summary().last_sequence == 2 && nv_udp_summary().successful_emissions == 2);
	for (i = 112; i < 128; i++) REQUIRE(last[i] == 0);
	sample.tv_nsec = 122;
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(nv_udp_summary().clock_faults == 1 && trace_calls == 2);
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(clock_calls == 3 && trace_calls == 2);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	clock_fail = 1;
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(nv_udp_summary().clock_faults == 1 && trace_calls == 0);
	for (i = 0; i < 4; i++) {
		reset(); REQUIRE(nv_udp_start("on") == 0);
		if (i == 0) sample.tv_sec = -1;
		if (i == 1) sample.tv_nsec = -1;
		if (i == 2) sample.tv_nsec = 1000000000L;
		if (i == 3) sample.tv_sec = (time_t)18446744074LL;
		PRESERVE(nv_udp_emit(&r));
		REQUIRE(nv_udp_summary().clock_faults == 1 && trace_calls == 0);
	}
	reset(); REQUIRE(nv_udp_start("on") == 0);
	trace_fail = 1;
	PRESERVE(nv_udp_emit(&r));
	PRESERVE(s = nv_udp_summary());
	REQUIRE(s.emission_faults == 1 && s.last_sequence == 1 && s.successful_emissions == 0);
	trace_fail = 0;
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(clock_calls == 1 && trace_calls == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	nv_udp_state.sequence = UINT64_MAX;
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(nv_udp_summary().identity_faults == 1 && clock_calls == 0);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	for (i = 0; i < NV_UDP_MAX_RECORDS; i++) PRESERVE(nv_udp_emit(&r));
	REQUIRE(nv_udp_summary().successful_emissions == NV_UDP_MAX_RECORDS);
	PRESERVE(nv_udp_emit(&r));
	REQUIRE(nv_udp_summary().cap_faults == 1 && trace_calls == NV_UDP_MAX_RECORDS && clock_calls == NV_UDP_MAX_RECORDS);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	PRESERVE(nv_udp_emit(NULL));
	REQUIRE(nv_udp_summary().identity_faults == 1);
	for (i = 0; i < 5; i++) {
		reset(); REQUIRE(nv_udp_start("on") == 0); r = record();
		if (i == 0) r.event = 0;
		if (i == 1) r.role = 4;
		if (i == 2) r.reason = 18;
		if (i == 3) r.case_id = 5;
		if (i == 4) r.fd = -2;
		PRESERVE(nv_udp_emit(&r));
		REQUIRE(nv_udp_summary().identity_faults == 1 && clock_calls == 0);
	}
}

static int
original_callback(struct nv_udp_record *storage, unsigned int *calls)
{
	(*calls)++;
	memset(storage, 0xee, sizeof(*storage)); /* Simulate retirement/reuse. */
	errno = ENOENT;
	return -2;
}

static void
callback_tests(void)
{
	struct nv_udp_record r = record(), child, context;
	struct nv_udp_ticket outer, inner, tickets[NV_UDP_MAX_DEPTH], rejected;
	unsigned int i, calls = 0;
	int result;
	r.event = 18; r.reason = 17;
	reset(); REQUIRE(nv_udp_start("on") == 0);
	r.service = nv_udp_object_begin();
	PRESERVE(outer = nv_udp_enter(&r));
	REQUIRE(outer.valid && outer.saved.callback == 2 && outer.saved.parent == 0);
	child = r; child.service = nv_udp_object_begin();
	PRESERVE(inner = nv_udp_enter(&child));
	REQUIRE(inner.saved.callback == 4 && inner.saved.parent == 2);
	PRESERVE(context = nv_udp_context());
	REQUIRE(context.service == 3 && context.callback == 4);
	result = original_callback(&child, &calls);
	REQUIRE(errno == ENOENT);
	nv_udp_object_end(inner.saved.service);
	nv_udp_leave(inner, result);
	REQUIRE(errno == ENOENT && calls == 1 && result == -2);
	REQUIRE(last[5] == 19 && last[24] == 3 && last[56] == 4 && last[64] == 2 && last[96] == 254);
	result = original_callback(&r, &calls);
	nv_udp_object_end(outer.saved.service);
	nv_udp_leave(outer, result);
	REQUIRE(errno == ENOENT && calls == 2 && nv_udp_summary().live_objects == 0);
	REQUIRE(last[24] == 1 && last[56] == 2 && last[64] == 0);
	/* A mid-callback fault stops emissions, but saved frames still unwind. */
	reset(); REQUIRE(nv_udp_start("on") == 0);
	r = record(); r.event = 16; r.result = 1;
	outer = nv_udp_enter(&r);
	clock_fail = 1;
	nv_udp_emit(&r);
	PRESERVE(nv_udp_leave(outer, 1));
	REQUIRE(nv_udp_summary().clock_faults == 1 && nv_udp_state.depth == 0 && trace_calls == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	for (i = 0; i < NV_UDP_MAX_DEPTH; i++) PRESERVE(tickets[i] = nv_udp_enter(&r));
	PRESERVE(rejected = nv_udp_enter(&r));
	REQUIRE(!rejected.valid && nv_udp_summary().stack_faults == 1 && nv_udp_state.identity == NV_UDP_MAX_DEPTH);
	for (i = NV_UDP_MAX_DEPTH; i > 0; i--) PRESERVE(nv_udp_leave(tickets[i-1], 1));
	REQUIRE(nv_udp_state.depth == 0 && trace_calls == NV_UDP_MAX_DEPTH);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	outer = nv_udp_enter(&r); inner = nv_udp_enter(&r);
	PRESERVE(nv_udp_leave(outer, 1));
	REQUIRE(nv_udp_summary().stack_faults == 1 && nv_udp_state.depth == 2);
	PRESERVE(nv_udp_leave(inner, 1)); PRESERVE(nv_udp_leave(outer, 1));
	REQUIRE(nv_udp_state.depth == 0);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	outer = nv_udp_enter(&r); outer.saved.service++;
	PRESERVE(nv_udp_leave(outer, 1));
	REQUIRE(nv_udp_summary().stack_faults == 1 && nv_udp_summary().live_objects == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	outer = nv_udp_enter(&r);
	PRESERVE(nv_udp_leave(outer, 1));
	PRESERVE(nv_udp_leave(outer, 1));
	REQUIRE(nv_udp_summary().stack_faults == 1);
	reset(); REQUIRE(nv_udp_start("on") == 0);
	trace_fail = 1;
	PRESERVE(outer = nv_udp_enter(&r));
	REQUIRE(outer.valid && nv_udp_summary().emission_faults == 1);
	result = original_callback(&r, &calls);
	nv_udp_leave(outer, result);
	REQUIRE(errno == ENOENT && result == -2 && calls == 3);
	REQUIRE(nv_udp_state.depth == 0 && trace_calls == 1 && clock_calls == 1);
}

static void
padding_tests(void)
{
	struct nv_udp_record a = record(), b = record();
	size_t i;
	for (i = offsetof(struct nv_udp_record, reason) + sizeof(a.reason);
	    i < offsetof(struct nv_udp_record, service); i++) {
		((unsigned char *)&a)[i] = 0x55;
		((unsigned char *)&b)[i] = 0xaa;
	}
	REQUIRE(nv_udp_same(&a, &b));
	b.case_id++;
	REQUIRE(!nv_udp_same(&a, &b));
}

static void
vectors(void)
{
	struct nv_udp_record r;
	unsigned char bytes[128];
	r = record();
	r.event = 8; r.service = UINT64_MAX; r.pending = 2; r.socket = 3;
	r.fd = 0; r.wire_length = UINT16_MAX; r.result = 1;
	r.attempt = UINT32_MAX; r.case_id = 4;
	nv_udp_pack(bytes, &r, UINT64_C(0x0102030405060708), UINT64_C(0x0807060504030201));
	REQUIRE(fwrite(bytes, 1, sizeof(bytes), stdout) == sizeof(bytes));
	r = record(); r.event = 20; r.reason = 8; r.callback = 2; r.parent = 3;
	r.result = -2; r.case_id = 2;
	nv_udp_pack(bytes, &r, UINT64_MAX, UINT64_MAX);
	REQUIRE(fwrite(bytes, 1, sizeof(bytes), stdout) == sizeof(bytes));
	reset(); REQUIRE(nv_udp_start("on") == 0);
	r = record(); r.service = nv_udp_object_begin();
	nv_udp_emit(&r); r.event = 2; nv_udp_emit(&r); nv_udp_object_end(r.service);
	REQUIRE(nv_udp_summary().live_objects == 0 && nv_udp_summary().successful_emissions == 2);
	REQUIRE(fwrite(first, 1, sizeof(first), stdout) == sizeof(first));
	REQUIRE(fwrite(last, 1, sizeof(last), stdout) == sizeof(last));
}

int
main(int argc, char **argv)
{
	if (argc != 2) return 64;
	if (strcmp(argv[1], "--vectors") == 0) {
		vectors();
		return fflush(stdout) != 0;
	}
	if (strcmp(argv[1], "--selftest") != 0) return 64;
	latch_tests(); identity_tests(); emission_tests(); callback_tests(); padding_tests();
	REQUIRE(puts("emitter regression checks passed") >= 0);
	return fflush(stdout) != 0;
}
