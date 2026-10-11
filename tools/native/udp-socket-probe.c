/* SPDX-License-Identifier: BSD-3-Clause */
/* Socket binding metadata holds no service/pending pointers or ancestry. */
void
nv_research_socket_begin(struct nv_udp_record *tag,
    const struct nv_udp_record *pending, int fd)
{
	int saved = errno;
	struct nv_udp_record r;
	if (!nv_udp_running() || pending->pending == 0)
		goto out;
	if (tag->socket != 0 || fd < 0 || pending->service == 0 ||
	    pending->attempt == 0 || pending->case_id < 1 || pending->case_id > 4) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.socket = nv_udp_object_begin();
	if (r.socket != 0) {
		r.fd = fd;
		r.case_id = pending->case_id;
		*tag = r;
		r.event = 5;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
	}
out:
	errno = saved;
}

void
nv_research_socket_use(const struct nv_udp_record *tag,
    const struct nv_udp_record *pending, int fd)
{
	int saved = errno;
	if (!nv_udp_running())
		goto out;
	if (tag->socket == 0 && pending->pending == 0)
		goto out;
	if (tag->socket == 0 || pending->pending == 0 || fd < 0 ||
	    tag->fd != fd || tag->case_id < 1 || tag->case_id > 4 ||
	    pending->service == 0 || pending->attempt == 0 ||
	    tag->case_id != pending->case_id)
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
out:
	errno = saved;
}

void
nv_research_socket_end(struct nv_udp_record *tag, int fd)
{
	int saved = errno;
	struct nv_udp_record r;
	if (!nv_udp_running() || tag->socket == 0)
		goto out;
	if (fd < 0 || tag->fd != fd) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	r = *tag;
	r.event = 6;
	r.parent = nv_udp_context().callback;
	nv_udp_emit(&r);
	nv_udp_object_end(tag->socket);
	memset(tag, 0, sizeof(*tag));
out:
	errno = saved;
}
