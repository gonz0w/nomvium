/* SPDX-License-Identifier: BSD-3-Clause */
/* Copied pending ancestry; never consult a service during retirement. */
void
nv_research_pending_begin(struct nv_udp_record *tag, uint64_t service,
    uint32_t case_id, uint32_t *attempt, int queued)
{
	int saved = errno;
	struct nv_udp_record r;
	if (!nv_udp_running() || service == 0)
		goto out;
	if (tag->pending != 0 || case_id < 1 || case_id > 4 ||
	    (queued != 0 && queued != 1)) {
		nv_udp_state.faults |= NV_UDP_IDENTITY_FAULT;
		goto out;
	}
	memset(&r, 0, sizeof(r));
	r.attempt = nv_udp_attempt(attempt);
	if (r.attempt == 0)
		goto out;
	r.pending = nv_udp_object_begin();
	if (r.pending == 0)
		goto out;
	r.service = service;
	r.case_id = case_id;
	r.fd = -1;
	*tag = r;
	r.event = 3;
	r.reason = queued ? 1 : 0;
	r.parent = nv_udp_context().callback;
	nv_udp_emit(&r);
out:
	errno = saved;
}

void
nv_research_pending_end(struct nv_udp_record *tag)
{
	int saved = errno;
	struct nv_udp_record r;
	if (nv_udp_running() && tag->pending != 0) {
		r = *tag;
		r.event = 4;
		r.parent = nv_udp_context().callback;
		nv_udp_emit(&r);
		nv_udp_object_end(tag->pending);
		memset(tag, 0, sizeof(*tag));
	}
	errno = saved;
}
