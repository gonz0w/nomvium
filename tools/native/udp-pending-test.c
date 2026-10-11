/* SPDX-License-Identifier: BSD-3-Clause */
/* Portable hooks around the actual reviewed pending constructor/destructor. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "line %d: %s\n", __LINE__, #v); exit(1); } } while (0)
static unsigned int clocks, traces, sends, timers, deletes, trees;
static int alloc_fail, timer_fail, copy_fail, send_ok = 1, clock_fail, trace_fail;
static unsigned char records[128][128];
static char operations[256];
static size_t op_count, live_allocations;
static void *held, *last_pending;
static int keep_pending;
static void op(char c) { REQUIRE(op_count < sizeof(operations)); operations[op_count++] = c; }
static int test_clock(struct timespec *ts) {
	clocks++; ts->tv_sec = 0; ts->tv_nsec = clocks; errno = EBUSY;
	return clock_fail ? -1 : 0;
}
static int test_trace(const unsigned char *bytes) {
	REQUIRE(traces < 128); memcpy(records[traces++], bytes, 128); errno = EACCES;
	return trace_fail ? -1 : 0;
}
#define NV_UDP_CLOCK(ts) test_clock(ts)
#define NV_UDP_TRACE(bytes) test_trace(bytes)
#include "pending-types.inc"
#include "pending-implementation.inc"

typedef struct rbnode { void *key; } rbnode_type;
struct comm_point { int unused; };
struct comm_reply { int unused; };
typedef int comm_point_callback_type(struct comm_point *, void *, int, struct comm_reply *);
struct comm_timer { struct nv_udp_record nv_timer; };
struct comm_base { int unused; } base;
struct port_comm { int unused; } port;
struct pending;
struct outside_network {
	struct comm_base *base;
	struct port_comm *unused_fds;
	struct pending *udp_wait_first, *udp_wait_last;
	void *pending;
} outnet;
struct serviced_query {
	struct outside_network *outnet;
	struct sockaddr_storage addr;
	socklen_t addrlen;
	int busy;
	uint64_t nv_service;
	uint32_t nv_case, nv_attempt;
};
struct sldns_buffer { unsigned char bytes[12]; size_t limit; } packet;
static void pending_udp_timer_cb(void *arg) { (void)arg; }
static void *test_allocate(size_t n, size_t size) {
	void *p;
	op('C'); errno = ENOMEM;
	if (alloc_fail) return NULL;
	if (held) { p = held; held = NULL; memset(p, 0, n * size); }
	else { p = calloc(n, size); REQUIRE(p); live_allocations++; }
	last_pending = p; return p;
}
static void test_release(void *p) {
	op('F');
	if (p && keep_pending && p == last_pending) { REQUIRE(!held); held = p; }
	else if (p) { REQUIRE(live_allocations); live_allocations--; free(p); }
	/* Original free hook leaves errno alone so adjacent probe effects are visible. */
}
static struct comm_timer *comm_timer_create(struct comm_base *b, void (*cb)(void *), void *arg) {
	struct comm_timer *tm;
	(void)b; REQUIRE(cb == pending_udp_timer_cb && arg == last_pending);
	op('N'); timers++; errno = ENOMEM;
	if (timer_fail) return NULL;
	tm = calloc(1, sizeof(*tm)); REQUIRE(tm); live_allocations++; return tm;
}
static void comm_timer_delete(struct comm_timer *tm) {
	REQUIRE(tm && tm->nv_timer.timer == 0); op('T'); deletes++;
	REQUIRE(live_allocations); live_allocations--; free(tm); errno = ENOENT;
}
static size_t sldns_buffer_limit(struct sldns_buffer *p) { return p->limit; }
static unsigned char *sldns_buffer_begin(struct sldns_buffer *p) { return p->bytes; }
static void *memdup(const void *bytes, size_t length) {
	void *p; op('M'); errno = ENOMEM;
	if (copy_fail) return NULL;
	p = malloc(length); REQUIRE(p); memcpy(p, bytes, length); live_allocations++; return p;
}
static void *rbtree_delete(void *tree, void *key) {
	(void)tree; REQUIRE(key); op('B'); trees++; return NULL;
}
static int randomize_and_send_udp(struct pending *, struct sldns_buffer *, int);
void pending_delete(struct outside_network *, struct pending *);
#define VERB_ALGO 1
#define verbose(...) ((void)0)
#define log_assert(x) REQUIRE(x)
#define calloc(n, size) test_allocate(n, size)
#define free(p) test_release(p)
#include "udp-pending-context.h"
#undef calloc
#undef free

static int randomize_and_send_udp(struct pending *p, struct sldns_buffer *buf, int timeout) {
	REQUIRE(p->sq->busy == 1 && p->node.key == p && buf == &packet && timeout == 376);
	op('S'); sends++; errno = ERANGE; return send_ok;
}
static struct serviced_query *service(void) {
	static const unsigned char q[] = "\000\000\000\001\000\000\000\000\000\000"
	    "\010positive\005probe\004test\000\000\001\000\001";
	struct serviced_query *sq = malloc(sizeof(*sq)); REQUIRE(sq);
	memset(sq, 0xff, sizeof(*sq));
#include "pending-service-init.inc"
	REQUIRE(sq->nv_service == 0 && sq->nv_case == 0 && sq->nv_attempt == 0);
	sq->outnet = &outnet; sq->busy = 0; sq->addrlen = sizeof(sq->addr);
	memset(&sq->addr, 0, sizeof(sq->addr));
	nv_research_service_begin(q, sizeof(q)-1, &sq->nv_service, &sq->nv_case);
	return sq;
}
static void service_end(struct serviced_query *sq) {
	nv_research_service_end(&sq->nv_service, &sq->nv_case);
	memset(sq, 0xff, sizeof(*sq)); free(sq);
}
static void reset(const char *mode) {
	REQUIRE(live_allocations == 0 && held == NULL);
	memset(&nv_udp_state, 0, sizeof(nv_udp_state)); memset(records, 0, sizeof(records));
	memset(&outnet, 0, sizeof(outnet)); outnet.base = &base; outnet.unused_fds = &port;
	memset(&packet, 0, sizeof(packet)); packet.limit = sizeof(packet.bytes);
	clocks = traces = sends = timers = deletes = trees = 0;
	alloc_fail = timer_fail = copy_fail = clock_fail = trace_fail = keep_pending = 0;
	op_count = 0; send_ok = 1; last_pending = NULL;
	REQUIRE(nv_research_start(mode) == 0);
}
static struct pending *query(struct serviced_query *sq) {
	return pending_udp_query(sq, &packet, 376, NULL, sq);
}
static void lifecycle(int queued, int fail_copy, int fail_send) {
	struct serviced_query *sq; struct pending *p;
	reset("on"); sq = service();
	if (queued) outnet.unused_fds = NULL;
	copy_fail = fail_copy; send_ok = !fail_send;
	p = query(sq); REQUIRE(sq->nv_attempt == 1);
	if (fail_copy || fail_send) {
		REQUIRE(p == NULL && deletes == 1 && live_allocations == 0);
		REQUIRE(errno == ENOENT && sq->busy == (fail_send ? 1 : 0));
		REQUIRE(op_count == 5 + (fail_send ? 2u : 0u));
		REQUIRE(memcmp(operations, fail_send ? "CNSBTFF" : "CNMTF", op_count) == 0);
		service_end(sq);
	} else {
		REQUIRE(p && p->node.key == p && p->nv_pending.pending == 2 && sq->busy == 0);
		REQUIRE(p->nv_pending.service == 1 && p->nv_pending.attempt == 1);
		if (queued) {
			REQUIRE(outnet.udp_wait_first == p && outnet.udp_wait_last == p && p->timeout == 376);
			REQUIRE(p->pkt_len == 12 && memcmp(p->pkt, packet.bytes, 12) == 0 && sends == 0);
		}
		service_end(sq); /* Native service storage is now poisoned and freed. */
		pending_delete(&outnet, p); REQUIRE(errno == ENOENT);
		REQUIRE(!outnet.udp_wait_first && !outnet.udp_wait_last);
	}
	REQUIRE(deletes == 1 && live_allocations == 0 && nv_udp_summary().live_objects == 0 && traces == 4);
}
static void reused_storage(void) {
	struct serviced_query *sq; struct pending *p, *next;
	reset("on"); sq = service(); p = query(sq); REQUIRE(p);
	keep_pending = 1; pending_delete(&outnet, p); keep_pending = 0;
	next = query(sq); REQUIRE(next == p && next->nv_pending.pending == 3 && next->nv_pending.attempt == 2);
	REQUIRE(sq->nv_attempt == 2 && held == NULL);
	pending_delete(NULL, next); service_end(sq);
	REQUIRE(live_allocations == 0 && trees == 1 && deletes == 2 && traces == 6 && nv_udp_summary().live_objects == 0);
}
static void queue_removal(void) {
	struct serviced_query *sq; struct pending *a, *b, *c;
	reset("on"); sq = service(); outnet.unused_fds = NULL;
	a = query(sq); b = query(sq); c = query(sq); REQUIRE(a && b && c);
	REQUIRE(a->next_waiting == b && b->next_waiting == c && c->next_waiting == NULL);
	pending_delete(&outnet, b); REQUIRE(outnet.udp_wait_first == a && outnet.udp_wait_last == c && a->next_waiting == c);
	pending_delete(&outnet, a); REQUIRE(outnet.udp_wait_first == c && outnet.udp_wait_last == c);
	pending_delete(&outnet, c); REQUIRE(!outnet.udp_wait_first && !outnet.udp_wait_last);
	service_end(sq); REQUIRE(live_allocations == 0 && sends == 0 && trees == 3 && deletes == 3 && traces == 8);
}
static void nested_retirement(void) {
	struct serviced_query *sq; struct pending *p;
	struct nv_udp_ticket ticket;
	reset("on"); sq = service();
	ticket = nv_research_delivery_enter(sq->nv_service, sq->nv_case, 0);
	p = query(sq); REQUIRE(p && p->nv_pending.pending == 3);
	service_end(sq); pending_delete(NULL, p);
	nv_research_delivery_leave(ticket, 0);
	REQUIRE(traces == 6 && nv_udp_state.depth == 0 && live_allocations == 0 && nv_udp_summary().live_objects == 0);
}
static void regressions(void) {
	const char *modes[] = {NULL, "off", "on"};
	struct serviced_query *sq; struct pending *p;
	struct nv_udp_record tag; uint32_t attempt; unsigned int i;
	for (i = 0; i < 3; i++) {
		reset(modes[i]); sq = service();
		if (i == 2) { service_end(sq); sq = calloc(1, sizeof(*sq)); REQUIRE(sq); sq->outnet = &outnet; }
		clocks = traces = 0; p = query(sq); REQUIRE(p && sq->nv_attempt == 0 && p->nv_pending.pending == 0);
		pending_delete(&outnet, p); service_end(sq); REQUIRE(clocks == 0 && traces == 0 && live_allocations == 0);
	}
	reset("off"); errno = EDOM;
	nv_research_pending_begin((void *)1, 99, 1, (void *)1, 0); nv_research_pending_end((void *)1);
	REQUIRE(errno == EDOM && traces == 0 && nv_udp_state.identity == 0);
	for (i = 0; i < 2; i++) {
		reset("on"); sq = service(); alloc_fail = i == 0; timer_fail = i == 1;
		REQUIRE(query(sq) == NULL && sq->nv_attempt == 0 && nv_udp_state.identity == 1 && live_allocations == 0);
		REQUIRE(op_count == (i == 0 ? 1u : 3u) && memcmp(operations, i == 0 ? "C" : "CNF", op_count) == 0);
		REQUIRE(errno == ENOMEM); service_end(sq); REQUIRE(nv_udp_summary().live_objects == 0);
	}
	reset("on"); sq = service(); sq->nv_attempt = UINT32_MAX;
	p = query(sq); REQUIRE(p && sends == 1 && sq->nv_attempt == UINT32_MAX && p->nv_pending.pending == 0);
	REQUIRE(nv_udp_summary().identity_faults == 1); pending_delete(&outnet, p); service_end(sq);
	REQUIRE(live_allocations == 0 && nv_udp_summary().live_objects == 1);
	reset("on"); sq = service(); nv_udp_state.identity = UINT64_MAX;
	p = query(sq); REQUIRE(p && sends == 1 && sq->nv_attempt == 1 && p->nv_pending.pending == 0);
	REQUIRE(nv_udp_summary().identity_faults == 1); pending_delete(&outnet, p); service_end(sq); REQUIRE(live_allocations == 0);
	reset("on"); memset(&tag, 0, sizeof(tag)); tag.pending = 3; attempt = 0; errno = EDOM;
	nv_research_pending_begin(&tag, 1, 1, &attempt, 0);
	REQUIRE(nv_udp_summary().identity_faults == 1 && attempt == 0 && tag.pending == 3 && errno == EDOM);
	for (i = 0; i < 2; i++) {
		reset("on"); sq = service(); if (i == 0) clock_fail = 1; else trace_fail = 1;
		p = query(sq); REQUIRE(p && sends == 1 && sq->busy == 0 && errno == ERANGE);
		pending_delete(&outnet, p); REQUIRE(deletes == 1 && trees == 1 && errno == ENOENT);
		service_end(sq); REQUIRE(live_allocations == 0 && nv_udp_summary().live_objects == 2);
		REQUIRE((i == 0 ? nv_udp_summary().clock_faults : nv_udp_summary().emission_faults) == 1);
	}
	pending_delete(NULL, NULL); REQUIRE(live_allocations == 0);
}
int main(int argc, char **argv) {
	if (argc != 2) return 64;
	if (strcmp(argv[1], "--selftest") == 0) { regressions(); puts("pending lifetime regression checks passed"); return 0; }
	if (strcmp(argv[1], "--normal") == 0) lifecycle(0, 0, 0);
	else if (strcmp(argv[1], "--queued") == 0) lifecycle(1, 0, 0);
	else if (strcmp(argv[1], "--copy-failure") == 0) lifecycle(1, 1, 0);
	else if (strcmp(argv[1], "--send-failure") == 0) lifecycle(0, 0, 1);
	else if (strcmp(argv[1], "--reuse") == 0) reused_storage();
	else if (strcmp(argv[1], "--queue-removal") == 0) queue_removal();
	else if (strcmp(argv[1], "--nested") == 0) nested_retirement();
	else return 64;
	REQUIRE(fwrite(records, 128, traces, stdout) == traces); return 0;
}
