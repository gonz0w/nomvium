/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable OpenBSD instrumentation capability, never a product helper. */
#include <sys/types.h>
#include <sys/ktrace.h>
#include <sys/stat.h>
#include <errno.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void
fail(const char *what)
{
	perror(what);
	exit(1);
}

static void
emit(unsigned int sequence, const char *stage)
{
	struct timespec ts;
	char record[128];
	int length, result, saved;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		fail("clock_gettime");
	length = snprintf(record, sizeof(record), "v1|%u|%s|%lld.%09ld",
	    sequence, stage, (long long)ts.tv_sec, ts.tv_nsec);
	if (length < 1 || (size_t)length >= sizeof(record))
		exit(1);
	errno = 0;
	result = utrace("dns_lab", record, (size_t)length);
	saved = errno;
	if (printf("EMIT\t%s\t%d\t%d\n", record, result, saved) < 0 ||
	    fflush(stdout) != 0)
		fail("emit output");
	if (result != 0)
		exit(1);
}

static void
command(char expected)
{
	struct pollfd input = { STDIN_FILENO, POLLIN, 0 };
	char byte;
	if (poll(&input, 1, 5000) != 1 || !(input.revents & POLLIN) ||
	    read(STDIN_FILENO, &byte, 1) != 1 || byte != expected)
		exit(1);
}

int
main(int argc, char **argv)
{
	struct passwd *pw;
	struct stat st;
	uid_t uid;
	gid_t gid;
	if (argc != 2 || strncmp(argv[1], "/var/dns-lab-usertrace.", 23) != 0 ||
	    getuid() != 0 || lstat(argv[1], &st) != 0 || !S_ISDIR(st.st_mode) ||
	    st.st_uid != 0 || (st.st_mode & 0777) != 0700)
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
	if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid)
		return 1;
	emit(1, "before");
	if (printf("READY\t%d\t%u\t%u\tstdio\tchroot\n", getpid(), uid, gid) < 0 ||
	    fflush(stdout) != 0)
		fail("ready output");
	command('a');
	/* Reassert the same confinement under trace; never broaden promises. */
	if (pledge("stdio", NULL) != 0)
		fail("pledge");
	emit(2, "enter");
	emit(3, "checkpoint");
	emit(4, "leave");
	if (puts("BATCHDONE") < 0 || fflush(stdout) != 0)
		fail("batch output");
	command('c');
	emit(5, "after");
	return 0;
}
