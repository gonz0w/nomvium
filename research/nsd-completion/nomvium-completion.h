/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef NOMVIUM_COMPLETION_H
#define NOMVIUM_COMPLETION_H
#include <sys/types.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stddef.h>

#define NV_ZONE_BYTES 73728
#define NV_PARSE_PADDING 256
enum nv_phase { NV_OFF, NV_PREPARING, NV_QUEUED, NV_PARSING, NV_PARSED,
    NV_RETIRED, NV_DONE, NV_FAILED };
enum { NV_READY=1, NV_OLD_WORKER=2, NV_OLD_MAIN=4, NV_ALL=7 };
struct nv_completion {
	_Atomic unsigned lock, poisoned, mode;
	unsigned phase, allow_reload, events;
	uint64_t generation;
	uint64_t dispatched;
	uint32_t serial;
	pid_t requester, owner, old_worker, old_main, new_worker;
	size_t bytes;
	char zone[256], digest[65], attempt[65];
	char data[NV_ZONE_BYTES + NV_PARSE_PADDING];
};
struct nv_snapshot {
	unsigned phase, events;
	uint64_t generation;
	uint32_t serial;
	pid_t owner, old_worker, old_main, new_worker;
	char zone[256], digest[65], attempt[65];
};

struct nv_completion *nv_create(void);
int nv_detach(struct nv_completion *);
void nv_fail(struct nv_completion *);
int nv_active(struct nv_completion *);
int nv_snapshot(struct nv_completion *, struct nv_snapshot *);
int nv_begin(struct nv_completion *, const char *, uint32_t, const char *,
    const char *, const char *);
int nv_allow_reload(struct nv_completion *);
int nv_dispatch(struct nv_completion *, uint64_t *);
int nv_take_parse(struct nv_completion *, const char *, char *, size_t,
    size_t *, uint64_t *, uint32_t *);
int nv_parsed(struct nv_completion *, uint64_t, uint32_t, unsigned);
int nv_bind_old(struct nv_completion *, uint64_t, pid_t, pid_t, pid_t);
int nv_start_worker(struct nv_completion *, uint64_t, pid_t);
int nv_ready(struct nv_completion *, uint64_t, pid_t);
int nv_reaped(struct nv_completion *, uint64_t, pid_t, int);
int nv_retired(struct nv_completion *, uint64_t);
int nv_complete(struct nv_completion *, uint64_t, int);
int nv_send_frame(int, const void *, size_t);
int nv_read_frame(int, void *, size_t);
#endif
