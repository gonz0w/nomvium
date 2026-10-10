/* SPDX-License-Identifier: BSD-3-Clause */
/* Private research core, not yet placed in Unbound or a product helper. */
#ifndef NV_UDP_PROBE_EMITTER_H
#define NV_UDP_PROBE_EMITTER_H

#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

/* Compile-time fault shims are for the separate regression executable only. */
#ifndef NV_UDP_CLOCK
#define NV_UDP_CLOCK(ts) clock_gettime(CLOCK_MONOTONIC, (ts))
#endif
#ifndef NV_UDP_TRACE
#ifndef __OpenBSD__
#error "Native emitter requires OpenBSD; portable tests must supply trace shim"
#endif
#include <sys/types.h>
#include <sys/ktrace.h>
#if !defined(KTR_USER_MAXLEN) || KTR_USER_MAXLEN < 128 || \
    !defined(KTR_USER_MAXIDLEN) || KTR_USER_MAXIDLEN < 7
#error "Native utrace ABI cannot hold the fixed nv_udp label and payload"
#endif
#define NV_UDP_TRACE(bytes) utrace("nv_udp", (bytes), 128)
#endif

#define NV_UDP_MAX_RECORDS 32768u
#define NV_UDP_MAX_DEPTH 16u
#define NV_UDP_CLOCK_FAULT 1u
#define NV_UDP_EMISSION_FAULT 2u
#define NV_UDP_IDENTITY_FAULT 4u
#define NV_UDP_STACK_FAULT 8u
#define NV_UDP_CAP_FAULT 16u

struct nv_udp_record {
	uint8_t event, role, reason;
	uint64_t service, pending, timer, arm, callback, parent, receive, socket;
	int32_t fd, result;
	uint16_t dns_id, wire_length;
	uint32_t timeout_ms, attempt, case_id;
};

struct nv_udp_ticket {
	struct nv_udp_record saved;
	unsigned int valid;
};

struct nv_udp_summary {
	unsigned int mode; /* 0 absent, 1 explicitly off, 2 explicitly on. */
	uint64_t last_sequence, successful_emissions;
	uint64_t clock_faults, emission_faults, identity_faults;
	uint64_t stack_faults, cap_faults, live_objects;
};

/* One process/thread only. This core never allocates or holds object pointers. */
static struct {
	unsigned int mode, faults, depth;
	uint64_t sequence, successful, identity, monotonic, live;
	struct nv_udp_record frames[NV_UDP_MAX_DEPTH];
} nv_udp_state;

static int
nv_udp_running(void)
{
	return nv_udp_state.mode == 2 && nv_udp_state.faults == 0;
}

/* Latch once before privilege drop. Rejection never resets an existing latch. */
static int
nv_udp_start(const char *value)
{
	int saved = errno, result = -1;
	if (nv_udp_state.mode != 0) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
	} else if (value == NULL || strcmp(value, "off") == 0) {
		nv_udp_state.mode = 1;
		result = 0;
	} else if (strcmp(value, "on") == 0) {
		nv_udp_state.mode = 2;
		result = 0;
	}
	errno = saved;
	return result;
}

static void
nv_udp_le(unsigned char *dst, uint64_t value, unsigned int n)
{
	unsigned int i;
	for (i = 0; i < n; i++) {
		dst[i] = (unsigned char)(value & 255u);
		value >>= 8;
	}
}

/* No C layout/padding, heap storage, names, addresses or native byte order. */
static void
nv_udp_pack(unsigned char bytes[128], const struct nv_udp_record *r,
    uint64_t sequence, uint64_t monotonic)
{
	memset(bytes, 0, 128);
	memcpy(bytes, "NVUP", 4);
	bytes[4] = 1;
	bytes[5] = r->event;
	bytes[6] = r->role;
	bytes[7] = r->reason;
	nv_udp_le(bytes + 8, sequence, 8);
	nv_udp_le(bytes + 16, monotonic, 8);
	nv_udp_le(bytes + 24, r->service, 8);
	nv_udp_le(bytes + 32, r->pending, 8);
	nv_udp_le(bytes + 40, r->timer, 8);
	nv_udp_le(bytes + 48, r->arm, 8);
	nv_udp_le(bytes + 56, r->callback, 8);
	nv_udp_le(bytes + 64, r->parent, 8);
	nv_udp_le(bytes + 72, r->receive, 8);
	nv_udp_le(bytes + 80, r->socket, 8);
	nv_udp_le(bytes + 88, (uint32_t)r->fd, 4);
	nv_udp_le(bytes + 92, r->dns_id, 2);
	nv_udp_le(bytes + 94, r->wire_length, 2);
	nv_udp_le(bytes + 96, (uint32_t)r->result, 4);
	nv_udp_le(bytes + 100, r->timeout_ms, 4);
	nv_udp_le(bytes + 104, r->attempt, 4);
	nv_udp_le(bytes + 108, r->case_id, 4);
}

static void
nv_udp_emit(const struct nv_udp_record *r)
{
	int saved = errno;
	struct timespec ts;
	uint64_t monotonic;
	unsigned char bytes[128];
	if (!nv_udp_running())
		goto out;
	if (r == NULL || r->event < 1 || r->event > 21 || r->role > 3 ||
	    r->reason > 17 || r->case_id < 1 || r->case_id > 4 || r->fd < -1) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	/* Check wrap independently even though the smaller record cap wins normally. */
	if (nv_udp_state.sequence == UINT64_MAX) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	if (nv_udp_state.sequence >= NV_UDP_MAX_RECORDS) {
		nv_udp_state.faults |= NV_UDP_CAP_FAULT;
		goto out;
	}
	if (NV_UDP_CLOCK(&ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 ||
	    ts.tv_nsec >= 1000000000L ||
	    (uint64_t)ts.tv_sec > (UINT64_MAX - (uint64_t)ts.tv_nsec) / 1000000000u) {
		nv_udp_state.faults |= NV_UDP_CLOCK_FAULT;
		goto out;
	}
	monotonic = (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
	if (nv_udp_state.sequence != 0 && monotonic < nv_udp_state.monotonic) {
		nv_udp_state.faults |= NV_UDP_CLOCK_FAULT;
		goto out;
	}
	nv_udp_state.monotonic = monotonic;
	nv_udp_state.sequence++;
	nv_udp_pack(bytes, r, nv_udp_state.sequence, monotonic);
	if (NV_UDP_TRACE(bytes) != 0)
		nv_udp_state.faults |= NV_UDP_EMISSION_FAULT;
	else
		nv_udp_state.successful++;
out:
	errno = saved;
}

/* All lifetime/receive/invocation IDs share this increasing namespace. */
static uint64_t
nv_udp_id(void)
{
	uint64_t id = 0;
	int saved = errno;
	if (nv_udp_running()) {
		if (nv_udp_state.identity == UINT64_MAX)
			nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		else
			id = ++nv_udp_state.identity;
	}
	errno = saved;
	return id;
}

/* Only tagged service/pending/timer/socket objects contribute to this count.
 * Placement must clear retired IDs and the Go ledger checks individual lives. */
static uint64_t
nv_udp_object_begin(void)
{
	uint64_t id = 0;
	int saved = errno;
	if (nv_udp_running()) {
		if (nv_udp_state.live == UINT64_MAX)
			nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		else if ((id = nv_udp_id()) != 0)
			nv_udp_state.live++;
	}
	errno = saved;
	return id;
}

static void
nv_udp_object_end(uint64_t id)
{
	int saved = errno;
	if (nv_udp_running()) {
		if (id == 0 || id > nv_udp_state.identity || nv_udp_state.live == 0)
			nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		else
			nv_udp_state.live--;
	}
	errno = saved;
}

static uint64_t
nv_udp_arm(uint64_t *generation)
{
	uint64_t result = 0;
	int saved = errno;
	if (nv_udp_running()) {
		if (generation == NULL || *generation == UINT64_MAX)
			nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		else
			result = ++*generation;
	}
	errno = saved;
	return result;
}

static uint32_t
nv_udp_attempt(uint32_t *generation)
{
	uint32_t result = 0;
	int saved = errno;
	if (nv_udp_running()) {
		if (generation == NULL || *generation == UINT32_MAX)
			nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		else
			result = ++*generation;
	}
	errno = saved;
	return result;
}

static struct nv_udp_record
nv_udp_context(void)
{
	struct nv_udp_record r;
	int saved = errno;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	if (nv_udp_running() && nv_udp_state.depth != 0)
		r = nv_udp_state.frames[nv_udp_state.depth - 1];
	errno = saved;
	return r;
}

/* Compare canonical fields, never unspecified struct padding. */
static int
nv_udp_same(const struct nv_udp_record *a, const struct nv_udp_record *b)
{
	unsigned char first[128], second[128];
	nv_udp_pack(first, a, 0, 0);
	nv_udp_pack(second, b, 0, 0);
	return memcmp(first, second, sizeof(first)) == 0;
}

/* Push copies ancestry before the real callback. It never owns native storage. */
static struct nv_udp_ticket
nv_udp_enter(const struct nv_udp_record *r)
{
	struct nv_udp_ticket ticket;
	int saved = errno;
	memset(&ticket, 0, sizeof(ticket));
	if (!nv_udp_running())
		goto out;
	if (nv_udp_state.depth == NV_UDP_MAX_DEPTH) {
		nv_udp_state.faults |= NV_UDP_STACK_FAULT;
		goto out;
	}
	if (r == NULL || (r->event != 16 && r->event != 18)) {
		nv_udp_state.faults |= NV_UDP_STACK_FAULT;
		goto out;
	}
	ticket.saved = *r;
	ticket.saved.parent = nv_udp_context().callback;
	ticket.saved.callback = nv_udp_id();
	if (ticket.saved.callback == 0)
		goto out;
	nv_udp_state.frames[nv_udp_state.depth++] = ticket.saved;
	ticket.valid = 1;
	nv_udp_emit(&ticket.saved);
out:
	errno = saved;
	return ticket;
}

/* Pop compares the complete snapshot; even a faulted emitter can unwind it.
 * Callers always execute their original callback, independently of valid/faults. */
static void
nv_udp_leave(struct nv_udp_ticket ticket, int32_t result)
{
	int saved = errno;
	struct nv_udp_record r;
	if (!ticket.valid)
		goto out;
	if (nv_udp_state.depth == 0 || !nv_udp_same(&ticket.saved,
	    &nv_udp_state.frames[nv_udp_state.depth - 1])) {
		nv_udp_state.faults |= NV_UDP_STACK_FAULT;
		goto out;
	}
	nv_udp_state.depth--;
	r = ticket.saved;
	r.event = r.event == 16 ? 17 : 19;
	r.result = result;
	nv_udp_emit(&r);
out:
	errno = saved;
}

/* Typed snapshot only: the shutdown writer/provenance adapter are later work. */
static struct nv_udp_summary
nv_udp_summary(void)
{
	struct nv_udp_summary s;
	int saved = errno;
	memset(&s, 0, sizeof(s));
	s.mode = nv_udp_state.mode;
	s.last_sequence = nv_udp_state.sequence;
	s.successful_emissions = nv_udp_state.successful;
	s.clock_faults = !!(nv_udp_state.faults & NV_UDP_CLOCK_FAULT);
	s.emission_faults = !!(nv_udp_state.faults & NV_UDP_EMISSION_FAULT);
	s.identity_faults = !!(nv_udp_state.faults & NV_UDP_IDENTITY_FAULT);
	s.stack_faults = !!(nv_udp_state.faults & NV_UDP_STACK_FAULT);
	s.cap_faults = !!(nv_udp_state.faults & NV_UDP_CAP_FAULT);
	if (nv_udp_state.live > UINT64_MAX - nv_udp_state.depth) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		s.live_objects = UINT64_MAX;
		s.identity_faults = 1;
	} else {
		s.live_objects = nv_udp_state.live + nv_udp_state.depth;
	}
	errno = saved;
	return s;
}

#endif /* NV_UDP_PROBE_EMITTER_H */
