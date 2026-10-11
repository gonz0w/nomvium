/* SPDX-License-Identifier: BSD-3-Clause */
/* Callback/action probes retain scalars, never service/pending pointers. */
struct nv_udp_ticket
nv_research_serviced_udp_enter(uint64_t service, uint32_t case_id,
    const struct nv_udp_record *pending, int error)
{
	int saved = errno;
	struct nv_udp_record r;
	struct nv_udp_ticket ticket;
	memset(&ticket, 0, sizeof(ticket));
	if (!nv_udp_running() || service == 0)
		goto out;
	if (case_id < 1 || case_id > 4 || pending == NULL ||
	    pending->pending == 0 || pending->service != service ||
	    pending->case_id != case_id || pending->attempt == 0 ||
	    error < -5 || error > 0) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.event = 18;
	r.reason = 16;
	r.service = service;
	r.case_id = case_id;
	r.pending = pending->pending;
	r.attempt = pending->attempt;
	r.result = error;
	r.fd = -1;
	ticket = nv_udp_enter(&r);
out:
	errno = saved;
	return ticket;
}

void
nv_research_service_action(struct nv_udp_ticket ticket,
    unsigned int reason, int status)
{
	int saved = errno;
	struct nv_udp_record r, parent;
	if (!nv_udp_running() || !ticket.valid)
		goto out;
	parent = nv_udp_context();
	if (ticket.saved.reason != 16 || !nv_udp_same(&parent, &ticket.saved) ||
	    reason < 9 || reason > 11 || status < 0 || status > 7) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.event = 21;
	r.reason = (uint8_t)reason;
	r.service = ticket.saved.service;
	r.case_id = ticket.saved.case_id;
	r.parent = parent.callback;
	r.result = status;
	r.fd = -1;
	nv_udp_emit(&r);
out:
	errno = saved;
}
