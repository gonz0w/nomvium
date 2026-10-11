/* SPDX-License-Identifier: BSD-3-Clause */
/* Worker delivery inherits only a validated serviced-UDP parent snapshot. */
struct nv_udp_ticket
nv_research_delivery_enter(uint64_t service, uint32_t case_id, int error)
{
	int saved = errno;
	struct nv_udp_record r, parent;
	struct nv_udp_ticket ticket;
	memset(&ticket, 0, sizeof(ticket));
	if (!nv_udp_running() || service == 0)
		goto out;
	if (case_id < 1 || case_id > 4 || error < -5 || error > 0)
		goto fault;
	memset(&r, 0, sizeof(r));
	r.event = 18;
	r.reason = 17;
	r.service = service;
	r.case_id = case_id;
	r.result = error;
	r.fd = -1;
	parent = nv_udp_context();
	if (parent.reason == 16) {
		if (parent.service != service || parent.case_id != case_id ||
		    parent.pending == 0 || parent.attempt == 0)
			goto fault;
		r.pending = parent.pending;
		r.attempt = parent.attempt;
	}
	ticket = nv_udp_enter(&r);
	goto out;
fault:
	nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
out:
	errno = saved;
	return ticket;
}
