/* SPDX-License-Identifier: BSD-3-Clause */
/* Portable hooks around actual reviewed timer/initial-callback source excerpts. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

static unsigned int clocks, traces, adds, dels, callbacks, sends, now_calls, logs;
static int add_result, del_result, trace_fail, clock_fail, alloc_fail, event_fail;
static int send_ok = 1, reuse;
static void *held;
static unsigned char records[128][128];
static char operations[128];
static size_t op_count;

#define REQUIRE(v) do { if (!(v)) { fprintf(stderr, "line %d: %s\n", __LINE__, #v); exit(1); } } while (0)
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
#include "timer-types.inc"
#include "timer-implementation.inc"

struct ub_event { int unused; } event;
struct event_base { void *base; } eb;
struct comm_base { struct event_base *eb; } base = {&eb};
struct internal_timer;
struct comm_timer;
struct outside_network { int do_udp; void *udp_buff; } outnet = {1, NULL};
struct serviced_query {
	struct outside_network *outnet;
	void *cblist;
	int tcp_upstream, ssl_upstream;
	uint64_t nv_service;
	uint32_t nv_case;
	struct comm_timer *timer;
};
static struct comm_timer *replacement;
static uint64_t replacement_service, old_service;
static uint32_t replacement_case, old_case;

void comm_timer_callback(int, short, void *);
static void *test_allocate(size_t n, size_t size) {
	void *p;
	op('C');
	if (alloc_fail) return NULL;
	if (held != NULL) {
		p = held; held = NULL; memset(p, 0, n * size); return p;
	}
	return calloc(n, size);
}
static void test_release(void *p) {
	op('R');
	if (reuse) { REQUIRE(held == NULL); held = p; }
	else free(p);
}
static struct ub_event *ub_event_new(void *b, int fd, int bits,
    void (*cb)(int, short, void *), void *arg) {
	(void)b; (void)fd; (void)bits; (void)cb; (void)arg; op('N');
	return event_fail ? NULL : &event;
}
static int ub_timer_add(struct ub_event *e, void *b,
    void (*cb)(int, short, void *), void *arg, struct timeval *tv) {
	(void)e; (void)b; (void)cb; (void)arg; (void)tv;
	op('A'); adds++; errno = ERANGE; return add_result;
}
static int ub_timer_del(struct ub_event *e) { (void)e; op('D'); dels++; errno = ENOENT; return del_result; }
static void ub_event_free(struct ub_event *e) { (void)e; op('F'); }
static void ub_comm_base_now(struct comm_base *b) { (void)b; now_calls++; }
static int serviced_udp_send(struct serviced_query *sq, void *b) { (void)sq; (void)b; sends++; errno = ENOSPC; return send_ok; }
static int serviced_tcp_send(struct serviced_query *sq, void *b) { return serviced_udp_send(sq, b); }
static void serviced_callbacks(struct serviced_query *, int, void *, void *);
#define ATTR_UNUSED(x) x __attribute__((unused))
#define UB_EV_TIMEOUT 1
#define NETEVENT_CLOSED -1
#define VERB_ALGO 1
#define log_err(...) (++logs)
#define log_assert(x) REQUIRE(x)
#define verbose(...) ((void)0)
#define fptr_ok(x) REQUIRE(x)
#define fptr_whitelist_comm_timer(x) ((x) != NULL)
#define calloc(n, size) test_allocate(n, size)
#define free(p) test_release(p)
#include "udp-initial-timer-context.h"
#undef calloc
#undef free

static void serviced_callbacks(struct serviced_query *sq, int error, void *c, void *rep) {
	(void)c; (void)rep; REQUIRE(error == NETEVENT_CLOSED); callbacks++;
	comm_timer_delete(sq->timer);
	nv_research_service_end(&sq->nv_service, &sq->nv_case);
	memset(sq, 0xff, sizeof(*sq)); free(sq); errno = ENOENT;
}
static void reset(const char *mode) {
	REQUIRE(held == NULL);
	memset(&nv_udp_state, 0, sizeof(nv_udp_state)); memset(records, 0, sizeof(records));
	clocks = traces = adds = dels = callbacks = sends = now_calls = logs = 0;
	add_result = del_result = trace_fail = clock_fail = alloc_fail = event_fail = reuse = 0;
	send_ok = 1; op_count = 0;
	REQUIRE(nv_research_start(mode) == 0);
}
static void service(uint64_t *id, uint32_t *which) {
	static const unsigned char q[] = "\000\000\000\001\000\000\000\000\000\000"
	    "\010positive\005probe\004test\000\000\001\000\001";
	nv_research_service_begin(q, sizeof(q)-1, id, which);
}
static struct serviced_query *query(int interested) {
	struct serviced_query *sq = calloc(1, sizeof(*sq));
	REQUIRE(sq != NULL); sq->outnet = &outnet;
	sq->cblist = interested ? sq : NULL;
	sq->timer = comm_timer_create(&base, serviced_timer_cb, sq); REQUIRE(sq->timer != NULL);
	service(&sq->nv_service, &sq->nv_case);
	nv_research_initial_timer_tag(&sq->timer->nv_timer, sq->nv_service, sq->nv_case);
	return sq;
}
static void cleanup(struct serviced_query *sq) {
	comm_timer_delete(sq->timer); nv_research_service_end(&sq->nv_service, &sq->nv_case); free(sq);
}
static void lifecycle(int deletion) {
	struct serviced_query *sq;
	struct timeval tv = {0, 0};
	reset("on"); sq = query(deletion != 1);
	if (deletion == 2) send_ok = 0;
	comm_timer_set(sq->timer, &tv); REQUIRE(errno == ERANGE && sq->timer->ev_timer->enabled == 1);
	comm_timer_callback(-1, 1, sq->timer);
	REQUIRE(now_calls == 1 && adds == 1);
	if (deletion) { REQUIRE(callbacks == 1 && sends == (deletion == 2 ? 1u : 0u) && errno == ENOENT); }
	else { REQUIRE(callbacks == 0 && sends == 1 && errno == ENOSPC); cleanup(sq); }
	REQUIRE(nv_udp_state.depth == 0 && nv_udp_summary().live_objects == 0);
	REQUIRE(traces == 12 && clocks == 12 && dels == 1);
}
static void rearm(void) {
	struct serviced_query *sq;
	struct timeval tv = {0, 0};
	reset("on"); sq = query(1); comm_timer_set(sq->timer, &tv);
	add_result = -9; del_result = -7;
	comm_timer_set(sq->timer, &tv);
	REQUIRE(adds == 2 && dels == 1 && sq->timer->ev_timer->enabled == 1);
	REQUIRE(sq->timer->nv_timer.arm == 2 && errno == ERANGE && logs == 1);
	REQUIRE(op_count == 5 && memcmp(operations, "CNADA", 5) == 0);
	cleanup(sq); REQUIRE(nv_udp_summary().live_objects == 0);
}
static void rejected_event(void) {
	struct serviced_query *sq;
	struct timeval tv = {0, 0};
	reset("on"); sq = query(1); comm_timer_set(sq->timer, &tv);
	comm_timer_callback(-1, 2, sq->timer);
	REQUIRE(now_calls == 0 && sends == 0 && callbacks == 0 && sq->timer->ev_timer->enabled == 1);
	cleanup(sq); REQUIRE(nv_udp_summary().live_objects == 0);
}
static void no_op(void *arg) { (void)arg; callbacks++; }
static void disabled_and_failures(void) {
	struct comm_timer *tm;
	struct timeval tv = {0, 0};
	struct nv_udp_record r;
	struct nv_udp_ticket ticket;
	struct serviced_query *sq;
	unsigned int i;
	const char *modes[] = {NULL, "off", "on"};
	for (i = 0; i < 3; i++) {
		reset(modes[i]); tm = comm_timer_create(&base, no_op, NULL); REQUIRE(tm != NULL);
		REQUIRE(tm == (void *)tm->ev_timer && tm->nv_timer.timer == 0);
		comm_timer_set(tm, &tv); comm_timer_set(tm, &tv); comm_timer_callback(-1, 1, tm); comm_timer_delete(tm);
		REQUIRE(adds == 2 && dels == 2 && callbacks == 1 && clocks == 0 && traces == 0 && nv_udp_state.identity == 0);
	}
	reset("off"); errno = EDOM;
	nv_research_initial_timer_tag((void *)1, 99, 1);
	r = nv_research_timer_arm_enter((void *)1, (void *)1); nv_research_timer_operation_return(r, -1);
	r = nv_research_timer_cancel_enter((void *)1); nv_research_timer_operation_return(r, -1);
	ticket = nv_research_dispatch_enter((void *)1, 1); nv_research_dispatch_leave(ticket);
	nv_research_timer_end((void *)1); REQUIRE(errno == EDOM && traces == 0 && clocks == 0);
	reset("on"); alloc_fail = 1; REQUIRE(comm_timer_create(&base, no_op, NULL) == NULL);
	REQUIRE(op_count == 1 && operations[0] == 'C' && nv_udp_state.identity == 0);
	reset("on"); event_fail = 1; REQUIRE(comm_timer_create(&base, no_op, NULL) == NULL);
	REQUIRE(op_count == 3 && memcmp(operations, "CNR", 3) == 0 && nv_udp_state.identity == 0);
	reset("on"); sq = query(1); cleanup(sq); REQUIRE(traces == 6 && nv_udp_summary().live_objects == 0);
	reset("on"); sq = query(1); sq->timer->nv_timer.arm = UINT64_MAX;
	comm_timer_set(sq->timer, &tv); REQUIRE(adds == 1 && sq->timer->nv_timer.arm == UINT64_MAX);
	REQUIRE(nv_udp_summary().identity_faults == 1); cleanup(sq); REQUIRE(nv_udp_summary().live_objects == 2);
	reset("on"); sq = query(1); tv.tv_usec = 1;
	comm_timer_set(sq->timer, &tv); REQUIRE(adds == 1 && nv_udp_summary().identity_faults == 1); cleanup(sq); tv.tv_usec = 0;
	for (i = 0; i < 2; i++) {
		reset("on"); sq = query(0); comm_timer_set(sq->timer, &tv);
		if (i == 0) trace_fail = 1; else clock_fail = 1;
		comm_timer_callback(-1, 1, sq->timer);
		REQUIRE(callbacks == 1 && dels == 1 && nv_udp_state.depth == 0 && errno == ENOENT);
		REQUIRE(nv_udp_summary().live_objects == 2 && (i == 0 ? nv_udp_summary().emission_faults : nv_udp_summary().clock_faults) == 1);
	}
}
static void reused_callback(void *arg) {
	struct comm_timer *old = arg;
	struct timeval tv = {0, 0};
	callbacks++; reuse = 1; comm_timer_delete(old); reuse = 0;
	nv_research_service_end(&old_service, &old_case);
	replacement = comm_timer_create(&base, no_op, NULL); REQUIRE(replacement == old);
	service(&replacement_service, &replacement_case);
	nv_research_initial_timer_tag(&replacement->nv_timer, replacement_service, replacement_case);
	comm_timer_set(replacement, &tv); errno = ENOTTY;
}
static void reused_storage(void) {
	struct comm_timer *tm;
	struct timeval tv = {0, 0};
	reset("on"); tm = comm_timer_create(&base, reused_callback, NULL); tm->cb_arg = tm;
	service(&old_service, &old_case); nv_research_initial_timer_tag(&tm->nv_timer, old_service, old_case);
	comm_timer_set(tm, &tv); comm_timer_callback(-1, 1, tm);
	REQUIRE(callbacks == 1 && errno == ENOTTY && replacement_service == 4 && replacement->nv_timer.timer == 5);
	comm_timer_delete(replacement); nv_research_service_end(&replacement_service, &replacement_case);
	REQUIRE(held == NULL && nv_udp_summary().live_objects == 0 && nv_udp_state.depth == 0 && traces == 18);
}
int main(int argc, char **argv) {
	if (argc != 2) return 64;
	if (strcmp(argv[1], "--selftest") == 0) { disabled_and_failures(); puts("initial timer regression checks passed"); return 0; }
	if (strcmp(argv[1], "--normal") == 0) lifecycle(0);
	else if (strcmp(argv[1], "--deletion") == 0) lifecycle(1);
	else if (strcmp(argv[1], "--send-failure") == 0) lifecycle(2);
	else if (strcmp(argv[1], "--rearm") == 0) rearm();
	else if (strcmp(argv[1], "--rejected") == 0) rejected_event();
	else if (strcmp(argv[1], "--reuse") == 0) reused_storage();
	else return 64;
	REQUIRE(fwrite(records, 128, traces, stdout) == traces); return 0;
}
