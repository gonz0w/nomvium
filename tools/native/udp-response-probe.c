/* SPDX-License-Identifier: BSD-3-Clause */
/* Generalized timer metadata only; original event operations remain unconditional. */
struct nv_udp_record
nv_research_timer_arm_enter(struct nv_udp_record *tag, const struct timeval *tv)
{
	int saved = errno;
	uint32_t duration = 0;
	struct nv_udp_record r;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	if (!nv_udp_running() || tag->timer == 0)
		goto out;
	if (tv == NULL)
		goto fault;
	if (tag->role == 1) {
		if (tv->tv_sec != 0 || tv->tv_usec != 0)
			goto fault;
	} else if (tag->role == 2 || tag->role == 3) {
		if (tag->pending == 0 || tag->attempt == 0 ||
		    tv->tv_sec < 0 || tv->tv_sec > 60 || tv->tv_usec < 0 ||
		    tv->tv_usec >= 1000000 || tv->tv_usec % 1000 != 0)
			goto fault;
		duration = (uint32_t)tv->tv_sec * 1000u + (uint32_t)tv->tv_usec / 1000u;
		if (duration == 0 || duration > 60000)
			goto fault;
	} else
		goto fault;
	if (nv_udp_arm(&tag->arm) == 0)
		goto out;
	r = *tag;
	r.event = 12;
	r.timeout_ms = duration;
	r.parent = nv_udp_context().callback;
	nv_udp_emit(&r);
	goto out;
fault:
	nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
out:
	errno = saved;
	return r;
}

void
nv_research_response_timer_tag(struct nv_udp_record *tag,
    const struct nv_udp_record *pending)
{
	int saved = errno;
	struct nv_udp_record r;
	if (!nv_udp_running() || pending->pending == 0)
		goto out;
	if (tag->timer != 0 || pending->service == 0 || pending->attempt == 0) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.service = pending->service;
	r.pending = pending->pending;
	r.attempt = pending->attempt;
	r.case_id = pending->case_id;
	r.role = 2;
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

void
nv_research_delay_role(struct nv_udp_record *tag)
{
	int saved = errno;
	if (nv_udp_running() && tag->timer != 0) {
		if (tag->role != 2 || tag->pending == 0 || tag->attempt == 0)
			nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		else
			tag->role = 3;
	}
	errno = saved;
}

struct nv_udp_ticket
nv_research_pending_timer_enter(const struct nv_udp_record *tag, unsigned int role)
{
	int saved = errno;
	struct nv_udp_record r, context;
	struct nv_udp_ticket ticket;
	memset(&ticket, 0, sizeof(ticket));
	if (!nv_udp_running() || tag->timer == 0)
		goto out;
	context = nv_udp_context();
	if ((role != 2 && role != 3) || tag->role != role || tag->arm == 0 ||
	    context.event != 16 || (context.result & 1) == 0 ||
	    context.role != role || context.timer != tag->timer ||
	    context.service != tag->service || context.pending != tag->pending ||
	    context.attempt != tag->attempt || context.case_id != tag->case_id ||
	    context.arm != tag->arm) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	r = *tag;
	r.event = 18;
	r.reason = role == 2 ? 14 : 15;
	r.result = role == 2 ? -2 : 0;
	ticket = nv_udp_enter(&r);
out:
	errno = saved;
	return ticket;
}

void
nv_research_pending_timer_leave(struct nv_udp_ticket ticket)
{
	nv_udp_leave(ticket, 0);
}
