/* SPDX-License-Identifier: BSD-3-Clause */
/* Value-only send snapshot; actual native operation always remains unconditional. */
struct nv_udp_record
nv_research_send_enter(const struct nv_udp_record *pending,
    const struct nv_udp_record *socket, int fd, unsigned int id,
    const unsigned char *wire, size_t length)
{
	int saved = errno;
	struct nv_udp_record r;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	if (!nv_udp_running() || pending->pending == 0)
		goto out;
	if (pending->service == 0 || pending->attempt == 0 ||
	    pending->case_id < 1 || pending->case_id > 4 || socket->socket == 0 ||
	    socket->case_id != pending->case_id || fd < 0 || socket->fd != fd ||
	    length < 12 || length > 65535 || id > 65535 || wire == NULL ||
	    (((unsigned int)wire[0] << 8) | wire[1]) != id) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	r.event = 7;
	r.service = pending->service;
	r.pending = pending->pending;
	r.attempt = pending->attempt;
	r.case_id = pending->case_id;
	r.socket = socket->socket;
	r.fd = fd;
	r.dns_id = (uint16_t)id;
	r.wire_length = (uint16_t)length;
	r.parent = nv_udp_context().callback;
	nv_udp_emit(&r);
out:
	errno = saved;
	return r;
}

void
nv_research_send_return(struct nv_udp_record r, int result)
{
	int saved = errno;
	if (!nv_udp_running() || r.pending == 0)
		goto out;
	if (r.event != 7 || (result != 0 && result != 1)) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	r.event = 8;
	r.result = result;
	nv_udp_emit(&r);
out:
	errno = saved;
}
