/* SPDX-License-Identifier: BSD-3-Clause */
/* Research-only value helpers embedded in existing util/netevent.c. */
void
nv_research_initial_timer_tag(struct nv_udp_record *tag, uint64_t service,
    uint32_t case_id)
{
	int saved = errno;
	struct nv_udp_record r;
	if (!nv_udp_running() || service == 0)
		goto out;
	if (tag->timer != 0) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.service = service;
	r.case_id = case_id;
	r.role = 1;
	r.fd = -1;
	r.timer = nv_udp_object_begin();
	if (r.timer != 0) {
		*tag = r;
		r.event = 10;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
	}
out:
	errno = saved;
}

struct nv_udp_record
nv_research_timer_arm_enter(struct nv_udp_record *tag, const struct timeval *tv)
{
	int saved = errno;
	struct nv_udp_record r;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	if (!nv_udp_running() || tag->timer == 0)
		goto out;
	/* Only initial-send timers are tagged by this partial placement. */
	if (tag->role != 1 || tv == NULL || tv->tv_sec != 0 || tv->tv_usec != 0) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	if (nv_udp_arm(&tag->arm) == 0)
		goto out;
	r = *tag;
	r.event = 12;
	r.parent = nv_udp_context().callback;
	nv_udp_emit(&r);
out:
	errno = saved;
	return r;
}

struct nv_udp_record
nv_research_timer_cancel_enter(const struct nv_udp_record *tag)
{
	int saved = errno;
	struct nv_udp_record r;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	if (nv_udp_running() && tag->timer != 0) {
		r = *tag;
		r.event = 14;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
	}
	errno = saved;
	return r;
}

void
nv_research_timer_operation_return(struct nv_udp_record r, int result)
{
	int saved = errno;
	if (r.timer != 0) {
		r.event = r.event == 12 ? 13 : 15;
		r.result = result;
		nv_udp_emit(&r);
	}
	errno = saved;
}

void
nv_research_timer_end(struct nv_udp_record *tag)
{
	int saved = errno;
	struct nv_udp_record r;
	if (nv_udp_running() && tag->timer != 0) {
		r = *tag;
		r.event = 11;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
		nv_udp_object_end(tag->timer);
		memset(tag, 0, sizeof(*tag));
	}
	errno = saved;
}

struct nv_udp_ticket
nv_research_dispatch_enter(const struct nv_udp_record *tag, int bits)
{
	int saved = errno;
	struct nv_udp_record r;
	struct nv_udp_ticket ticket;
	memset(&ticket, 0, sizeof(ticket));
	if (nv_udp_running() && tag->timer != 0) {
		r = *tag;
		r.event = 16;
		r.reason = (bits & 1) ? 0 : 12;
		r.result = bits;
		ticket = nv_udp_enter(&r);
	}
	errno = saved;
	return ticket;
}

void
nv_research_dispatch_leave(struct nv_udp_ticket ticket)
{
	nv_udp_leave(ticket, ticket.saved.result);
}

struct nv_udp_ticket
nv_research_initial_enter(uint64_t service, uint32_t case_id)
{
	int saved = errno;
	struct nv_udp_record r, context;
	struct nv_udp_ticket ticket;
	memset(&ticket, 0, sizeof(ticket));
	if (!nv_udp_running() || service == 0)
		goto out;
	context = nv_udp_context();
	if (context.event != 16 || context.role != 1 || context.service != service ||
	    context.case_id != case_id || (context.result & 1) == 0) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.event = 18;
	r.reason = 13;
	r.service = service;
	r.case_id = case_id;
	r.fd = -1;
	ticket = nv_udp_enter(&r);
out:
	errno = saved;
	return ticket;
}

void
nv_research_initial_leave(struct nv_udp_ticket ticket)
{
	nv_udp_leave(ticket, 0);
}
