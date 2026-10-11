/* SPDX-License-Identifier: BSD-3-Clause */
/* Receive IDs are observations, not objects. No input pointers are retained. */
struct nv_udp_record
nv_research_receive_begin(const struct nv_udp_record *socket, int fd)
{
	int saved = errno;
	struct nv_udp_record r;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	if (!nv_udp_running() || socket->socket == 0)
		goto out;
	if (fd < 0 || socket->fd != fd || socket->case_id < 1 ||
	    socket->case_id > 4) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	r.receive = nv_udp_id();
	r.socket = socket->socket;
	r.fd = fd;
	r.case_id = socket->case_id;
	r.parent = nv_udp_context().callback;
out:
	errno = saved;
	return r;
}

void
nv_research_reply_lookup(struct nv_udp_record r,
    const struct nv_udp_record *pending, unsigned int reason,
    unsigned int id, size_t length, int error)
{
	int saved = errno;
	if (!nv_udp_running())
		goto out;
	if (r.receive == 0) {
		if (pending != NULL && pending->pending != 0)
			goto fault;
		goto out;
	}
	if (r.socket == 0 || r.fd < 0 || r.case_id < 1 || r.case_id > 4 ||
	    length > 65535 || id > 65535)
		goto fault;
	if (reason == 2) {
		if (error < -5 || error >= 0 || length != 0 || id != 0 || pending)
			goto fault;
	} else if (reason == 3) {
		if (error != 0 || length >= 12 || id != 0 || pending)
			goto fault;
	} else if (reason >= 4 && reason <= 6) {
		if (error != 0 || length < 12)
			goto fault;
		if (reason == 4) {
			if (pending != NULL)
				goto fault;
		} else {
			if (pending == NULL || pending->pending == 0 ||
			    pending->service == 0 || pending->attempt == 0 ||
			    pending->case_id != r.case_id)
				goto fault;
			r.service = pending->service;
			r.pending = pending->pending;
			r.attempt = pending->attempt;
		}
	} else
		goto fault;
	r.event = 9;
	r.reason = (uint8_t)reason;
	r.dns_id = (uint16_t)id;
	r.wire_length = (uint16_t)length;
	r.result = error;
	nv_udp_emit(&r);
	goto out;
fault:
	nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
out:
	errno = saved;
}
