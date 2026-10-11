/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual patched native bodies with portable allocation/event hooks. */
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
static unsigned int clocks, traces, adds, dels, now_calls, user_calls, lowers, waits, logs;
static int add_result, del_result, clock_fail, trace_fail, fail_alloc, fail_event, fail_copy;
static int allocations, keep_storage, create_replacement, retire_service = 1;
static unsigned char records[128][128];
static struct { void *p; size_t size; int held; } slots[64];
static int test_clock(struct timespec *ts) {
	clocks++; ts->tv_sec = 0; ts->tv_nsec = clocks; errno = EBUSY; return clock_fail ? -1 : 0;
}
static int test_trace(const unsigned char *bytes) {
	REQUIRE(traces < 128); memcpy(records[traces++], bytes, 128); errno = EACCES; return trace_fail ? -1 : 0;
}
#define NV_UDP_CLOCK(ts) test_clock(ts)
#define NV_UDP_TRACE(bytes) test_trace(bytes)
#include "response-types.inc"
#include "response-implementation.inc"

typedef struct rbnode { void *key; } rbnode_type;
struct comm_point { int unused; } cp;
struct comm_reply { int unused; };
typedef int comm_point_callback_type(struct comm_point *, void *, int, struct comm_reply *);
struct ub_event { int unused; } event;
struct event_base { void *base; } eb;
struct comm_base { struct event_base *eb; } base = {&eb};
struct comm_timer;
struct internal_timer;
struct pending;
struct port_comm { struct comm_point *cp; } port = {&cp};
struct outside_network {
	struct comm_base *base;
	struct port_comm *unused_fds;
	struct pending *udp_wait_first, *udp_wait_last;
	void *pending;
	int delayclose;
	struct timeval delay_tv;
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
static struct serviced_query *replacement_service;
static struct pending *replacement;
static struct comm_timer *changing_timer;
static int corrupt_ancestry;
void comm_timer_callback(int, short, void *);
void pending_udp_timer_cb(void *);
void pending_udp_timer_delay_cb(void *);
void pending_delete(struct outside_network *, struct pending *);
static void *test_allocate(size_t, size_t);
static void test_release(void *);
static int randomize_and_send_udp(struct pending *, struct sldns_buffer *, int);
static void outnet_send_wait_udp(struct outside_network *);
static struct ub_event *ub_event_new(void *b, int fd, int bits,
    void (*cb)(int, short, void *), void *arg) {
	(void)b; (void)fd; (void)bits; (void)cb; (void)arg; errno = ENOMEM; return fail_event ? NULL : &event;
}
static int ub_timer_add(struct ub_event *e, void *b,
    void (*cb)(int, short, void *), void *arg, struct timeval *tv) {
	(void)e; (void)b; (void)cb; (void)arg; (void)tv; adds++; errno = ERANGE; return add_result;
}
static int ub_timer_del(struct ub_event *e) { (void)e; dels++; errno = ENOENT; return del_result; }
static void ub_event_free(struct ub_event *e) { (void)e; }
static void ub_comm_base_now(struct comm_base *);
static void *memdup(const void *bytes, size_t length) {
	void *p; if (fail_copy) return NULL; p = test_allocate(1, length); if (p) memcpy(p, bytes, length); return p;
}
static size_t sldns_buffer_limit(struct sldns_buffer *p) { return p->limit; }
static unsigned char *sldns_buffer_begin(struct sldns_buffer *p) { return p->bytes; }
static void *rbtree_delete(void *tree, void *key) { (void)tree; REQUIRE(key); return NULL; }
static void portcomm_loweruse(struct outside_network *o, struct port_comm *p) { REQUIRE(o == &outnet && p == &port); lowers++; }
#define ATTR_UNUSED(x) x __attribute__((unused))
#define UB_EV_TIMEOUT 1
#define NETEVENT_TIMEOUT -2
#define VERB_ALGO 1
#define log_assert(x) REQUIRE(x)
#define log_err(...) (++logs)
#define verbose(...) ((void)0)
#define fptr_ok(x) REQUIRE(x)
#define fptr_whitelist_comm_timer(x) ((x) != NULL)
#define fptr_whitelist_pending_udp(x) ((x) != NULL)
#define calloc(n, size) test_allocate(n, size)
#define free(p) test_release(p)
#include "udp-response-context.h"
#undef calloc
#undef free

static void ub_comm_base_now(struct comm_base *b) {
	(void)b; now_calls++;
	if (corrupt_ancestry) changing_timer->nv_timer.pending++;
}

static void *test_allocate(size_t n, size_t size) {
	unsigned int i; void *p;
	REQUIRE(n == 1); allocations++;
	if (fail_alloc == allocations) return NULL;
	for (i = 0; i < 64; i++) if (slots[i].p && slots[i].held && slots[i].size == size) {
		slots[i].held = 0; memset(slots[i].p, 0, size); return slots[i].p;
	}
	p = calloc(n, size); REQUIRE(p);
	for (i = 0; i < 64; i++) if (!slots[i].p) { slots[i].p = p; slots[i].size = size; return p; }
	REQUIRE(0); return NULL;
}
static void test_release(void *p) {
	unsigned int i;
	if (!p) return;
	for (i = 0; i < 64; i++) if (slots[i].p == p) {
		REQUIRE(!slots[i].held);
		if (keep_storage && (slots[i].size == sizeof(struct pending) || slots[i].size == sizeof(struct internal_timer)))
			slots[i].held = 1;
		else { free(p); memset(&slots[i], 0, sizeof(slots[i])); }
		return;
	}
	REQUIRE(0);
}
static void empty_allocations(void) { unsigned int i; for (i = 0; i < 64; i++) REQUIRE(!slots[i].p); }
static struct serviced_query *service(void) {
	static const unsigned char q[] = "\000\000\000\001\000\000\000\000\000\000"
	    "\010positive\005probe\004test\000\000\001\000\001";
	struct serviced_query *sq = calloc(1, sizeof(*sq)); REQUIRE(sq);
	sq->outnet = &outnet; sq->addrlen = sizeof(sq->addr);
	nv_research_service_begin(q, sizeof(q)-1, &sq->nv_service, &sq->nv_case); return sq;
}
static void end_service(struct serviced_query *sq) {
	nv_research_service_end(&sq->nv_service, &sq->nv_case); memset(sq, 0xff, sizeof(*sq)); free(sq);
}
static int expired(struct comm_point *c, void *arg, int error, struct comm_reply *reply) {
	REQUIRE(c == &cp && error == -2 && reply == NULL); user_calls++;
	if (retire_service) end_service(arg);
	errno = EINTR; return 99;
}
static int randomize_and_send_udp(struct pending *p, struct sldns_buffer *buf, int timeout) {
	struct timeval tv = {0, 376000};
	REQUIRE(p->sq->busy == 1 && p->node.key == p && buf == &packet && timeout == 376);
	p->pc = &port; comm_timer_set(p->timer, &tv); return 1;
}
static struct pending *query(struct serviced_query *sq, int interested) {
	return pending_udp_query(sq, &packet, 376, interested ? expired : NULL, sq);
}
static void outnet_send_wait_udp(struct outside_network *o) {
	REQUIRE(o == &outnet); waits++;
	if (create_replacement) {
		create_replacement = 0; keep_storage = 0;
		replacement_service = service(); replacement = query(replacement_service, 0); REQUIRE(replacement);
	}
}
static void reset(const char *mode) {
	empty_allocations(); memset(&nv_udp_state, 0, sizeof(nv_udp_state)); memset(records, 0, sizeof(records));
	memset(&outnet, 0, sizeof(outnet)); outnet.base = &base; outnet.unused_fds = &port; outnet.delay_tv.tv_usec = 500000;
	memset(&packet, 0, sizeof(packet)); packet.limit = sizeof(packet.bytes);
	clocks = traces = adds = dels = now_calls = user_calls = lowers = waits = logs = 0;
	add_result = del_result = clock_fail = trace_fail = fail_alloc = fail_event = fail_copy = 0;
	allocations = keep_storage = create_replacement = 0; retire_service = 1;
	corrupt_ancestry = 0; changing_timer = NULL;
	REQUIRE(nv_research_start(mode) == 0);
}
static void expiry(int delay, int waiters, int interested) {
	struct serviced_query *sq; struct pending *p; struct comm_timer *tm; struct pending queued;
	reset("on"); sq = service(); p = query(sq, interested); REQUIRE(p); tm = p->timer;
	outnet.delayclose = delay;
	if (waiters) { memset(&queued, 0, sizeof(queued)); outnet.udp_wait_first = outnet.udp_wait_last = &queued; }
	if (!interested) end_service(sq);
	comm_timer_callback(-1, 1, tm);
	REQUIRE(user_calls == (unsigned int)interested && nv_udp_state.depth == 0);
	if (delay && !waiters) {
		REQUIRE(p->timer->nv_timer.role == 3 && p->timer->nv_timer.arm == 2 && p->cb == NULL);
		REQUIRE(tm->callback == pending_udp_timer_delay_cb && tm->ev_timer->enabled == 1 && adds == 2 && dels == 0);
		comm_timer_callback(-1, 1, tm); REQUIRE(now_calls == 2 && waits == 1 && lowers == 1 && errno == ENOENT);
		REQUIRE(traces == 20);
	} else { REQUIRE(now_calls == 1 && waits == 1 && lowers == 1 && errno == ENOENT && traces == 14); }
	REQUIRE(user_calls == (unsigned int)interested && dels == 1 && nv_udp_summary().live_objects == 0); empty_allocations();
}
static void queued(int failure) {
	struct serviced_query *sq; struct pending *p;
	reset("on"); sq = service(); outnet.unused_fds = NULL; fail_copy = failure;
	p = query(sq, 0);
	if (failure) REQUIRE(!p);
	else { REQUIRE(p && p->timer->nv_timer.arm == 0 && adds == 0); pending_delete(&outnet, p); }
	end_service(sq); REQUIRE(traces == 8 && dels == 1 && nv_udp_summary().live_objects == 0); empty_allocations();
}
static void rearm(int failed) {
	struct serviced_query *sq; struct pending *p; struct timeval tv = {60, 0};
	reset("on"); sq = service(); p = query(sq, 0); REQUIRE(p);
	if (failed) { add_result = -9; del_result = -7; }
	else { tv.tv_sec = 0; tv.tv_usec = 1000; }
	comm_timer_set(p->timer, &tv);
	REQUIRE(adds == 2 && dels == 1 && p->timer->nv_timer.arm == 2 && p->timer->ev_timer->enabled == 1 && errno == ERANGE && logs == (unsigned int)failed);
	pending_delete(&outnet, p); end_service(sq);
	REQUIRE(traces == 14 && nv_udp_summary().live_objects == 0); empty_allocations();
}
static void rejection(void) {
	struct serviced_query *sq; struct pending *p;
	reset("on"); sq = service(); p = query(sq, 1); REQUIRE(p);
	comm_timer_callback(-1, 2, p->timer);
	REQUIRE(user_calls == 0 && now_calls == 0 && p->timer->ev_timer->enabled == 1);
	pending_delete(&outnet, p); end_service(sq);
	REQUIRE(traces == 12 && nv_udp_summary().live_objects == 0); empty_allocations();
}
static void reused_storage(void) {
	struct serviced_query *sq; struct pending *p; struct comm_timer *tm;
	reset("on"); sq = service(); p = query(sq, 0); REQUIRE(p); tm = p->timer; end_service(sq);
	keep_storage = create_replacement = 1; comm_timer_callback(-1, 1, tm);
	REQUIRE(replacement == p && replacement->timer == tm && replacement->nv_pending.pending == 7 && tm->nv_timer.timer == 8);
	REQUIRE(nv_udp_state.depth == 0); pending_delete(&outnet, replacement); end_service(replacement_service);
	REQUIRE(traces == 24 && nv_udp_summary().live_objects == 0); empty_allocations();
}
static void noop(void *arg) { (void)arg; user_calls++; }
static void regressions(void) {
	struct serviced_query *sq; struct pending *p; struct comm_timer *tm;
	struct timeval tv; struct nv_udp_record r; struct nv_udp_ticket ticket;
	unsigned int i; const char *modes[] = {NULL, "off", "on"};
	const struct timeval invalid[] = {{0,0},{-1,0},{61,0},{60,1000},{0,-1},{0,1000000},{0,1}};
	for (i = 0; i < 3; i++) {
		reset(modes[i]); sq = service(); if (i == 2) { end_service(sq); sq = calloc(1,sizeof(*sq)); REQUIRE(sq); sq->outnet = &outnet; }
		clocks = traces = 0; p = query(sq, 0); REQUIRE(p && p->timer->nv_timer.timer == 0 && sq->nv_attempt == 0);
		pending_delete(&outnet, p); end_service(sq); REQUIRE(clocks == 0 && traces == 0); empty_allocations();
	}
	reset("off"); errno = EDOM;
	nv_research_response_timer_tag((void *)1, (void *)1); nv_research_delay_role((void *)1);
	ticket = nv_research_pending_timer_enter((void *)1, 2); nv_research_pending_timer_leave(ticket);
	r = nv_research_timer_arm_enter((void *)1, (void *)1); REQUIRE(r.timer == 0 && errno == EDOM && traces == 0);
	for (i = 0; i < 3; i++) {
		reset("on"); sq = service(); fail_alloc = i < 2 ? (int)i+1 : 0; fail_event = i == 2;
		REQUIRE(query(sq,0) == NULL && sq->nv_attempt == 0 && traces == 1 && nv_udp_state.identity == 1);
		end_service(sq); REQUIRE(nv_udp_summary().live_objects == 0); empty_allocations();
	}
	for (i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++) {
		reset("on"); sq = service(); p = query(sq,0); REQUIRE(p); tv = invalid[i]; comm_timer_set(p->timer, &tv);
		REQUIRE(adds == 2 && dels == 1 && p->timer->nv_timer.arm == 1 && nv_udp_summary().identity_faults == 1);
		pending_delete(&outnet,p); end_service(sq); REQUIRE(nv_udp_summary().live_objects == 3); empty_allocations();
	}
	reset("on"); sq = service(); p = query(sq,0); REQUIRE(p); tv.tv_sec = 0; tv.tv_usec = 1000;
	comm_timer_set(p->timer,&tv); REQUIRE(p->timer->nv_timer.arm == 2 && nv_udp_state.faults == 0);
	pending_delete(&outnet,p); end_service(sq); REQUIRE(nv_udp_summary().live_objects == 0); empty_allocations();
	for (i = 0; i < 5; i++) {
		reset("on"); sq = service(); p = query(sq,1); REQUIRE(p);
		if (i == 0) p->timer->nv_timer.role = 3;
		if (i == 1) p->timer->nv_timer.arm = 0;
		if (i == 2) clock_fail = 1;
		if (i == 3) trace_fail = 1;
		if (i == 4) { corrupt_ancestry = 1; changing_timer = p->timer; }
		comm_timer_callback(-1,1,p->timer); REQUIRE(user_calls == 1 && waits == 1 && lowers == 1 && dels == 1 && errno == ENOENT);
		REQUIRE(nv_udp_state.faults && nv_udp_state.depth == 0 && nv_udp_summary().live_objects == 3); empty_allocations();
	}
	reset("on"); sq = service(); p = query(sq,0); REQUIRE(p); p->timer->nv_timer.arm = UINT64_MAX;
	tv.tv_sec = 0; tv.tv_usec = 1000; comm_timer_set(p->timer,&tv); REQUIRE(adds == 2 && p->timer->nv_timer.arm == UINT64_MAX && nv_udp_summary().identity_faults == 1);
	pending_delete(&outnet,p); end_service(sq); empty_allocations();
	reset("on"); sq = service(); tm = comm_timer_create(&base,noop,NULL); REQUIRE(tm);
	nv_research_initial_timer_tag(&tm->nv_timer,sq->nv_service,sq->nv_case); tv.tv_sec = tv.tv_usec = 0;
	comm_timer_set(tm,&tv); comm_timer_callback(-1,1,tm); REQUIRE(user_calls == 1 && nv_udp_state.faults == 0);
	comm_timer_delete(tm); end_service(sq); REQUIRE(nv_udp_summary().live_objects == 0); empty_allocations();
}
int main(int argc, char **argv) {
	if (argc != 2) return 64;
	if (strcmp(argv[1],"--selftest") == 0) { regressions(); puts("response timer regression checks passed"); return 0; }
	if (strcmp(argv[1],"--expiry") == 0) expiry(0,0,1);
	else if (strcmp(argv[1],"--delay") == 0) expiry(1,0,1);
	else if (strcmp(argv[1],"--waiters") == 0) expiry(1,1,1);
	else if (strcmp(argv[1],"--no-interest") == 0) expiry(0,0,0);
	else if (strcmp(argv[1],"--queued") == 0) queued(0);
	else if (strcmp(argv[1],"--copy-failure") == 0) queued(1);
	else if (strcmp(argv[1],"--rearm") == 0) rearm(1);
	else if (strcmp(argv[1],"--minimum") == 0) rearm(0);
	else if (strcmp(argv[1],"--rejected") == 0) rejection();
	else if (strcmp(argv[1],"--reuse") == 0) reused_storage();
	else return 64;
	REQUIRE(fwrite(records,128,traces,stdout) == traces); return 0;
}
