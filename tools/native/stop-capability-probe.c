/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable capability source only. No native constructor is wired yet. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error This probe requires authenticated native OpenBSD amd64 inputs
#endif
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "stop-capability-records.h"

typedef char nv_rlim_width[sizeof(rlim_t) * CHAR_BIT == 64 ? 1 : -1];
typedef char nv_rlim_unsigned[(rlim_t)-1 > 0 ? 1 : -1];
struct identity { uid_t uid; gid_t gid; int pid, tid; };

static int
reassert(void *arg)
{
	struct identity *id = arg;
	uid_t r, e, s;
	gid_t gr, ge, gs;
	return getresuid(&r, &e, &s) != 0 || getresgid(&gr, &ge, &gs) != 0 ||
	    r != id->uid || e != id->uid || s != id->uid ||
	    gr != id->gid || ge != id->gid || gs != id->gid ||
	    getgroups(0, NULL) != 0 || getpid() != id->pid ||
	    getthrid() != id->tid || getsid(0) != id->pid ||
	    getpgrp() != id->pid || pledge("stdio", NULL) != 0;
}
static int self_stop(void *arg) { (void)arg; return raise(SIGSTOP); }
static int
read_nofile(void *arg, uint64_t *soft, uint64_t *hard)
{
	struct rlimit limits;
	int result, saved;
	(void)arg;
	result = getrlimit(RLIMIT_NOFILE, &limits);
	saved = errno;
	if (result == 0) {
		*soft = (uint64_t)limits.rlim_cur;
		*hard = (uint64_t)limits.rlim_max;
	}
	errno = saved;
	return result;
}
static ssize_t
write_record(void *arg, const char *record, size_t length)
{
	(void)arg;
	return write(STDERR_FILENO, record, length);
}
static int
pause_five(void *arg)
{
	const struct timespec duration = { 5, 0 };
	(void)arg;
	return nanosleep(&duration, NULL); /* Never retry/extend a failed pause. */
}
static int
private_dir(int fd)
{
	struct stat st;
	return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 &&
	    (st.st_mode & 07777) == 0700;
}
/* Hold each directory component rather than checking then traversing a leaf. */
static int
enter_root(const char *path)
{
	static const char prefix[] = "/var/dns-lab-stop.";
	char outer[sizeof(prefix) + 8];
	int varfd, outerfd, rootfd, empty = 1, saved;
	DIR *dir;
	struct dirent *entry;
	size_t i;
	if (strlen(path) != strlen(prefix) + 8 + 5 ||
	    strncmp(path, prefix, strlen(prefix)) != 0 ||
	    strcmp(path + strlen(prefix) + 8, "/root") != 0)
		return -1;
	for (i = strlen(prefix); i < strlen(prefix) + 8; ++i)
		if (!((path[i] >= 'a' && path[i] <= 'z') ||
		    (path[i] >= 'A' && path[i] <= 'Z') ||
		    (path[i] >= '0' && path[i] <= '9')))
			return -1;
	memcpy(outer, path, strlen(prefix) + 8);
	outer[strlen(prefix) + 8] = '\0';
	/* /var is a system directory; parent must authenticate its route too. */
	varfd = open("/var", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (varfd == -1)
		return -1;
	outerfd = openat(varfd, outer + 5,
	    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	close(varfd);
	if (outerfd == -1)
		return -1;
	rootfd = private_dir(outerfd) ? openat(outerfd, "root",
	    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
	close(outerfd);
	if (rootfd == -1)
		return -1;
	if (!private_dir(rootfd) || (dir = fdopendir(rootfd)) == NULL) {
		close(rootfd);
		return -1;
	}
	errno = 0;
	while ((entry = readdir(dir)) != NULL)
		if (strcmp(entry->d_name, ".") != 0 &&
		    strcmp(entry->d_name, "..") != 0)
			empty = 0;
	saved = errno;
	/* Enter the held inode while DIR still owns its descriptor. */
	if (!empty || saved != 0 || fchdir(dirfd(dir)) != 0 || chroot(".") != 0 ||
	    chdir("/") != 0) {
		closedir(dir);
		return -1;
	}
	closedir(dir);
	return 0;
}
int
main(int argc, char **argv)
{
	const struct nv_stop_abi abi = { 64, (uint64_t)RLIM_INFINITY,
	    (uint64_t)RLIM_SAVED_CUR, (uint64_t)RLIM_SAVED_MAX };
	const struct nv_stop_ops ops = { self_stop, reassert, read_nofile,
	    write_record, pause_five };
	struct passwd *pw;
	struct stat output;
	struct identity id;
	int mode, flags;
	if (argc != 3 || getuid() != 0 || geteuid() != 0 ||
	    getpid() != getsid(0) || getpid() != getpgrp())
		return 1;
	if (strcmp(argv[2], "normal") == 0) mode = 0;
	else if (strcmp(argv[2], "early-zero") == 0) mode = 1;
	else if (strcmp(argv[2], "early-17") == 0) mode = 2;
	else if (strcmp(argv[2], "early-signal") == 0) mode = 3;
	else if (strcmp(argv[2], "interrupt") == 0) mode = 4;
	else return 1;
	flags = fcntl(STDERR_FILENO, F_GETFL);
	if (flags == -1 || (flags & O_ACCMODE) == O_RDONLY ||
	    fstat(STDERR_FILENO, &output) != 0 || !S_ISREG(output.st_mode) ||
	    output.st_uid != 0 || (output.st_mode & 07777) != 0600 ||
	    output.st_nlink != 1 || output.st_size != 0 ||
	    lseek(STDERR_FILENO, 0, SEEK_CUR) != 0 ||
	    abi.infinity == 0 || abi.saved_cur == 0 || abi.saved_max == 0)
		return 1;
	pw = getpwnam("_unbound");
	if (pw == NULL || pw->pw_uid == 0 || pw->pw_gid == 0)
		return 1;
	id.uid = pw->pw_uid; id.gid = pw->pw_gid;
	id.pid = getpid(); id.tid = getthrid();
	if (id.pid <= 0 || id.tid <= 0 || enter_root(argv[1]) != 0)
		return 1;
	closefrom(3);
	if (setgroups(0, NULL) != 0 || setresgid(id.gid, id.gid, id.gid) != 0 ||
	    setresuid(id.uid, id.uid, id.uid) != 0 || reassert(&id) != 0)
		return 1;
	if (mode == 1) return 0;
	if (mode == 2) return 17;
	if (mode == 3) { (void)raise(SIGKILL); return 1; }
	return nv_stop_run(id.pid, id.tid, &abi, &ops, &id, mode == 4);
}
