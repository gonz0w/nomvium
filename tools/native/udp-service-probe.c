/* SPDX-License-Identifier: BSD-3-Clause */
/* Research wrappers embedded in the exact six-target patch, never installed. */
#include <stdio.h>
#include <unistd.h>

#ifndef NV_UDP_SUMMARY_WRITE
#define NV_UDP_SUMMARY_WRITE(bytes, length) write(STDERR_FILENO, (bytes), (length))
#endif

int
nv_research_start(const char *value)
{
	return nv_udp_start(value);
}

/* qbuf is the copied wire query without its two-byte DNS ID. No name escapes. */
static uint32_t
nv_research_case(const unsigned char *q, size_t length)
{
	static const struct {
		const unsigned char *wire;
		size_t length;
	} cases[] = {
		{(const unsigned char *)"\010positive\005probe\004test", 21},
		{(const unsigned char *)"\006silent\005probe\004test", 19},
		{(const unsigned char *)"\007wrongid\005probe\004test", 20},
		{(const unsigned char *)"\011badopcode\005probe\004test", 22}
	};
	size_t i, j, end;
	if (!nv_udp_running() || q == NULL || length < 10 || length > 65535 ||
	    (q[0] & 0xf8) != 0 || q[2] != 0 || q[3] != 1 ||
	    q[4] != 0 || q[5] != 0 || q[6] != 0 || q[7] != 0 ||
	    q[8] != 0 || q[9] > 1)
		return 0;
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		end = 10 + cases[i].length;
		if (length < end + 4 || q[end] != 0 || q[end + 1] != 1 ||
		    q[end + 2] != 0 || q[end + 3] != 1)
			continue;
		for (j = 0; j < cases[i].length; j++) {
			unsigned char c = q[10 + j];
			if (c >= 'A' && c <= 'Z')
				c += 'a' - 'A';
			if (c != cases[i].wire[j])
				break;
		}
		if (j == cases[i].length)
			return (uint32_t)i + 1;
	}
	return 0;
}

void
nv_research_service_begin(const unsigned char *q, size_t length,
    uint64_t *service, uint32_t *case_id)
{
	int saved = errno;
	struct nv_udp_record r;
	*service = 0;
	*case_id = nv_research_case(q, length);
	if (*case_id != 0 && (*service = nv_udp_object_begin()) != 0) {
		memset(&r, 0, sizeof(r));
		r.event = 1;
		r.service = *service;
		r.case_id = *case_id;
		r.fd = -1;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
	}
	errno = saved;
}

void
nv_research_service_end(uint64_t *service, uint32_t *case_id)
{
	int saved = errno;
	struct nv_udp_record r;
	if (*service != 0) {
		memset(&r, 0, sizeof(r));
		r.event = 2;
		r.service = *service;
		r.case_id = *case_id;
		r.fd = -1;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
		nv_udp_object_end(*service);
	}
	*service = 0;
	*case_id = 0;
	errno = saved;
}

struct nv_udp_ticket
nv_research_delivery_enter(uint64_t service, uint32_t case_id, int error)
{
	int saved = errno;
	struct nv_udp_record r;
	struct nv_udp_ticket ticket;
	memset(&ticket, 0, sizeof(ticket));
	if (service != 0 && nv_udp_running()) {
		memset(&r, 0, sizeof(r));
		r.event = 18;
		r.reason = 17;
		r.service = service;
		r.case_id = case_id;
		r.result = error;
		r.fd = -1;
		ticket = nv_udp_enter(&r);
	}
	errno = saved;
	return ticket;
}

void
nv_research_delivery_leave(struct nv_udp_ticket ticket, int result)
{
	nv_udp_leave(ticket, result);
}

void
nv_research_worker_outcome(int error, unsigned int reason)
{
	int saved = errno;
	struct nv_udp_record r = nv_udp_context();
	if (r.service != 0 && r.callback != 0 && r.reason == 17) {
		r.event = 20;
		r.reason = (uint8_t)reason;
		r.result = error;
		nv_udp_emit(&r);
	}
	errno = saved;
}

/* One attempt only, after daemon cleanup. Incomplete output is not evidence. */
int
nv_research_summary_write(void)
{
	int saved = errno, length, result = -1;
	struct nv_udp_summary s = nv_udp_summary();
	char bytes[256];
	length = snprintf(bytes, sizeof(bytes),
	    "NV_UDP_SUMMARY 1 %u %llu %llu %llu %llu %llu %llu %llu %llu\n",
	    s.mode, (unsigned long long)s.last_sequence,
	    (unsigned long long)s.successful_emissions,
	    (unsigned long long)s.clock_faults,
	    (unsigned long long)s.emission_faults,
	    (unsigned long long)s.identity_faults,
	    (unsigned long long)s.stack_faults,
	    (unsigned long long)s.cap_faults, (unsigned long long)s.live_objects);
	if (length > 0 && (size_t)length < sizeof(bytes) &&
	    NV_UDP_SUMMARY_WRITE(bytes, (size_t)length) == length)
		result = 0;
	errno = saved;
	return result;
}
