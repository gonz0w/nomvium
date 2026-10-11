/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable synthetic core driver. No resolver or production helper. */
#include <sys/types.h>
#include <sys/stat.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "udp-probe-emitter.h"

static void
fail(const char *what)
{
	perror(what);
	exit(1);
}

#define PRESERVE(call) do { \
	errno = EDOM; \
	call; \
	if (errno != EDOM) fail("probe changed errno"); \
} while (0)

static void
command(char expected)
{
	struct pollfd input = { STDIN_FILENO, POLLIN, 0 };
	char byte;
	if (poll(&input, 1, 5000) != 1 || !(input.revents & POLLIN) ||
	    read(STDIN_FILENO, &byte, 1) != 1 || byte != expected)
		exit(1);
}

static int
original_callback(struct nv_udp_record *storage, unsigned int *calls)
{
	(*calls)++;
	memset(storage, 0xee, sizeof(*storage));
	errno = ENOENT;
	return -2;
}

static void
batch(void)
{
	struct nv_udp_record r, context;
	struct nv_udp_ticket ticket;
	struct nv_udp_summary summary;
	uint64_t arm = 0, service;
	uint32_t attempt = 0;
	unsigned int calls = 0;
	int result;
	memset(&r, 0, sizeof(r));
	r.fd = -1;
	r.case_id = 1;
	PRESERVE(service = nv_udp_object_begin());
	r.service = service;
	r.event = 1;
	PRESERVE(nv_udp_emit(&r));
	PRESERVE(arm = nv_udp_arm(&arm));
	PRESERVE(attempt = nv_udp_attempt(&attempt));
	r.event = 18;
	r.reason = 17;
	PRESERVE(ticket = nv_udp_enter(&r));
	PRESERVE(context = nv_udp_context());
	if (nv_udp_running() && (service != 1 || arm != 1 || attempt != 1 ||
	    !ticket.valid || context.service != 1 || context.callback != 2))
		exit(1);
	if (!nv_udp_running() && (service != 0 || arm != 0 || attempt != 0 ||
	    ticket.valid || context.callback != 0))
		exit(1);
	/* Cleanup and return use value snapshots after original storage destruction. */
	result = original_callback(&r, &calls);
	context.event = 2;
	context.reason = 0;
	nv_udp_emit(&context);
	nv_udp_object_end(service);
	nv_udp_leave(ticket, result);
	if (errno != ENOENT || result != -2 || calls != 1)
		exit(1);
	PRESERVE(summary = nv_udp_summary());
	if (summary.live_objects || summary.clock_faults || summary.emission_faults ||
	    summary.identity_faults || summary.stack_faults || summary.cap_faults ||
	    summary.last_sequence != (summary.mode == 2 ? 4u : 0u) ||
	    summary.successful_emissions != summary.last_sequence)
		exit(1);
	if (printf("SUMMARY\t%u\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\n",
	    summary.mode, (unsigned long long)summary.last_sequence,
	    (unsigned long long)summary.successful_emissions,
	    (unsigned long long)summary.clock_faults,
	    (unsigned long long)summary.emission_faults,
	    (unsigned long long)summary.identity_faults,
	    (unsigned long long)summary.stack_faults,
	    (unsigned long long)summary.cap_faults,
	    (unsigned long long)summary.live_objects) < 0 ||
	    puts("BATCHDONE") < 0 || fflush(stdout) != 0)
		fail("summary output");
}

int
main(int argc, char **argv)
{
	struct passwd *pw;
	struct stat st;
	uid_t uid, real_uid, effective_uid, saved_uid;
	gid_t gid, real_gid, effective_gid, saved_gid;
	int latched;
	if (argc != 2 || strncmp(argv[1], "/var/dns-lab-emitter.", 21) != 0 ||
	    getuid() != 0 || lstat(argv[1], &st) != 0 || !S_ISDIR(st.st_mode) ||
	    st.st_uid != 0 || (st.st_mode & 0777) != 0700)
		return 1;
	PRESERVE(latched = nv_udp_start(getenv("NOMVIUM_UDP_PROBE")));
	if (latched != 0)
		return 1;
	pw = getpwnam("_unbound");
	if (pw == NULL || pw->pw_uid == 0 || pw->pw_gid == 0)
		return 1;
	uid = pw->pw_uid;
	gid = pw->pw_gid;
	closefrom(3);
	if (chroot(argv[1]) != 0 || chdir("/") != 0 ||
	    setgroups(0, NULL) != 0 || setresgid(gid, gid, gid) != 0 ||
	    setresuid(uid, uid, uid) != 0 || pledge("stdio", NULL) != 0)
		fail("confinement");
	if (getresuid(&real_uid, &effective_uid, &saved_uid) != 0 ||
	    getresgid(&real_gid, &effective_gid, &saved_gid) != 0 ||
	    real_uid != uid || effective_uid != uid || saved_uid != uid ||
	    real_gid != gid || effective_gid != gid || saved_gid != gid ||
	    getgroups(0, NULL) != 0)
		return 1;
	if (printf("READY\t%d\t%u\t%u\t%u\t%u\t%u\t%u\t0\tstdio\tchroot\t%d\t%d\n",
	    getpid(), real_uid, effective_uid, saved_uid, real_gid, effective_gid,
	    saved_gid, KTR_USER_MAXLEN, KTR_USER_MAXIDLEN) < 0 ||
	    fflush(stdout) != 0)
		fail("ready output");
	command('a');
	if (pledge("stdio", NULL) != 0)
		fail("pledge");
	batch();
	command('c');
	return 0;
}
