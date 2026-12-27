/* SPDX-License-Identifier: BSD-3-Clause */
#include "entry.h"
#include <sys/types.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#if defined(__OpenBSD__)
#include <sha2.h>
#define HASH_CTX SHA2_CTX
#define HASH_INIT(c) SHA256Init(c)
#define HASH_UPDATE(c,b,n) SHA256Update(c,b,n)
#define HASH_FINAL(b,c) SHA256Final(b,c)
#elif defined(__APPLE__)
#define COMMON_DIGEST_FOR_OPENSSL
#include <CommonCrypto/CommonDigest.h>
#define HASH_CTX CC_SHA256_CTX
#define HASH_INIT(c) CC_SHA256_Init(c)
#define HASH_UPDATE(c,b,n) CC_SHA256_Update(c,b,(CC_LONG)(n))
#define HASH_FINAL(b,c) CC_SHA256_Final(b,c)
#else
#error unqualified entry platform
#endif

static int qualification(void *s, enum nv_role r, const struct nv_profile *p)
{
	(void)s; (void)r; (void)p;
	/* Missing actual entry/owner/child reservation and installed closure issuer.
	 * Neither fixed IDs, a table of limits nor a pathname supplies that proof. */
	return -1;
}
static int identity(void *s, enum nv_role r, const struct nv_profile *p)
{
	gid_t group;
	(void)s;
	if (getuid() != geteuid() || getgid() != getegid()) return -1;
	if (r == NV_M || r == NV_FILTER_M || r == NV_FEED)
		return getuid() != p->uid || getgid() != p->gid ||
		    getgroups(1, &group) != 1 || group != p->gid ? -1 : 0;
	return getuid() != 0 || getgid() != 0 ? -1 : 0;
}
static int descriptors(void *s, enum nv_role r)
{
	struct stat st;
	int type;
	socklen_t n = sizeof(type);
	(void)s;
	if ((r == NV_M || r == NV_FILTER_M || r == NV_FEED) && (fstat(3, &st) || !S_ISSOCK(st.st_mode) ||
	    getsockopt(3, SOL_SOCKET, SO_TYPE, &type, &n) ||
	    n != sizeof(type) || type != SOCK_STREAM)) return -1;
	if (r == NV_FEED) {
		int i, flags;
		for (i = 4; i < 12; ++i) {
			if (fstat(i, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
			    st.st_nlink != 1 || (st.st_mode & 07777) != 0600 || st.st_size != 0 ||
			    (flags = fcntl(i, F_GETFL)) < 0 || (flags & O_ACCMODE) != O_WRONLY)
				return -1;
		}
	}
	/* P cannot accept a caller's lease; M alone retains its protocol fd3.
	 * Native descriptor operations are intercepted in portable fixtures. */
#if defined(__OpenBSD__) || defined(NV_ENTRY_DESCRIPTOR_TEST)
	int result;
	/* Fixed nonnegative thresholds make EBADF the documented already-empty
	 * range. Interruption and every other uncertain outcome refuse, once. */
	errno = 0;
	result = closefrom(r == NV_FEED ? 12 : (r == NV_M || r == NV_FILTER_M) ? 4 : 3);
	return result == 0 || (result == -1 && errno == EBADF) ? 0 : -1;
#else
	/* Darwin can compile/hash/fixture this source; it cannot admit the target
	 * descriptor contract. Do not emulate OpenBSD closefrom with a racy scan. */
	return -1;
#endif
}
static int same(const struct stat *a, const struct stat *b)
{
	if (a->st_dev != b->st_dev || a->st_ino != b->st_ino ||
	    a->st_mode != b->st_mode || a->st_uid != b->st_uid ||
	    a->st_gid != b->st_gid || a->st_nlink != b->st_nlink ||
	    a->st_size != b->st_size || a->st_flags != b->st_flags ||
	    a->st_gen != b->st_gen) return 0;
#if defined(__APPLE__)
	return a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec &&
	    a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
	    a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
	    a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
	return a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
	    a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
	    a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
	    a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}
struct path {
	char names[8][256];
	struct stat facts[8];
	int fd[8], n;
};
static int close_path(struct path *p)
{
	int bad = 0, i;
	for (i = p->n - 1; i >= 0; --i) {
		if (p->fd[i] >= 0 && close(p->fd[i])) bad = 1;
		p->fd[i] = -1; /* Once only; a close error is never retried. */
	}
	return bad ? -1 : 0;
}
static int recheck(struct path *p)
{
	int i;
	struct stat held, named;
	for (i = 0; i < p->n; ++i)
		if (fstat(p->fd[i], &held) || lstat(p->names[i], &named) ||
		    !same(&held, &p->facts[i]) || !same(&named, &p->facts[i])) return -1;
	return 0;
}
static int open_path(struct path *p, const char *name, int lease)
{
	size_t i, length = strlen(name);
	int j, dir;
	struct stat after;
	memset(p, 0, sizeof(*p));
	for (j = 0; j < 8; ++j) p->fd[j] = -1;
	if (!length || length >= sizeof(p->names[0]) || name[0] != '/') return -1;
	strcpy(p->names[p->n++], "/");
	for (i = 1; i <= length; ++i) {
		if (name[i] != '/' && name[i] != '\0') continue;
		if (p->n == 8) return -1;
		memcpy(p->names[p->n], name, i);
		p->names[p->n++][i] = '\0';
	}
	for (j = 0; j < p->n; ++j) {
		struct stat *st = &p->facts[j];
		dir = j < p->n - 1;
		if (lstat(p->names[j], st) || st->st_uid != 0 ||
		    (st->st_mode & 07022)) return -1;
		if (dir) {
			if (!S_ISDIR(st->st_mode) || !st->st_nlink) return -1;
		} else if (!S_ISREG(st->st_mode) || st->st_nlink != 1 ||
		    (lease ? ((st->st_mode & 07777) != 0600 || st->st_size != 0) :
		    (!(st->st_mode & 0111) || st->st_size < 1 || st->st_size > 16777216)))
			return -1;
		p->fd[j] = open(p->names[j], (lease && !dir ? O_RDWR : O_RDONLY) |
		    O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (dir ? O_DIRECTORY : 0));
		if (p->fd[j] < 0 || fstat(p->fd[j], &after) || !same(st, &after)) return -1;
	}
	return recheck(p);
}
static int shared(void *s)
{
	struct path p;
	int fd, bad, flags;
	struct stat held, named;
	(void)s;
	bad = open_path(&p, NV_ENTRY_LEASE, 1);
	fd = p.n ? p.fd[p.n - 1] : -1;
	if (bad || fd < 0 || flock(fd, LOCK_SH | LOCK_NB) || recheck(&p)) {
		(void)close_path(&p);
		return -1;
	}
	/* Release ancestor FDs first; the actual lease stays owned. */
	p.fd[p.n - 1] = -1;
	if (close_path(&p)) return -1; /* Retain lease until kernel exit on error. */
	if (fd != 3) {
		if (dup2(fd, 3) != 3) return -1;
		if (close(fd)) return -1;
	}
	flags = fcntl(3, F_GETFD);
	if (flags < 0 || fcntl(3, F_SETFD, flags & ~FD_CLOEXEC) ||
	    fcntl(3, F_GETFD) != (flags & ~FD_CLOEXEC) || fstat(3, &held) ||
	    lstat(NV_ENTRY_LEASE, &named) || !same(&held, &named) ||
	    !same(&held, &p.facts[p.n-1])) return -1;
	return 0;
}
static int image(void *s, const char *name, const char *want)
{
	struct path p;
	HASH_CTX hash;
	unsigned char block[32768], digest[32];
	static const char alphabet[] = "0123456789abcdef";
	char text[65];
	off_t offset = 0;
	ssize_t n;
	int fd, bad, i;
	(void)s;
	bad = open_path(&p, name, 0);
	if (bad) { (void)close_path(&p); return -1; }
	fd = p.fd[p.n-1];
	HASH_INIT(&hash);
	while (offset < p.facts[p.n-1].st_size) {
		size_t count = sizeof(block);
		if (p.facts[p.n-1].st_size - offset < (off_t)count)
			count = (size_t)(p.facts[p.n-1].st_size - offset);
		n = pread(fd, block, count, offset);
		if (n != (ssize_t)count) { bad = 1; break; }
		HASH_UPDATE(&hash, block, count);
		offset += n;
	}
	HASH_FINAL(digest, &hash);
	for (i = 0; i < 32; ++i) {
		text[2*i] = alphabet[digest[i] >> 4];
		text[2*i+1] = alphabet[digest[i] & 15];
	}
	text[64] = '\0';
	if (strcmp(text, want) || recheck(&p)) bad = 1;
	if (close_path(&p)) bad = 1;
	return bad ? -1 : 0;
}
static int limits(void *s, const struct nv_limit *l)
{
	int i;
	const int resources[] = {RLIMIT_DATA, RLIMIT_STACK, RLIMIT_NOFILE, RLIMIT_CORE, RLIMIT_FSIZE};
	const uint64_t values[] = {l->data, l->stack, l->nofile, 0, l->fsize};
	struct rlimit old, next, actual;
	(void)s;
	for (i = 0; i < 5; ++i) {
		if (resources[i] == RLIMIT_FSIZE && !l->fsize) continue;
		next.rlim_cur = next.rlim_max = (rlim_t)values[i];
		if ((resources[i] != RLIMIT_CORE && !values[i]) || (uint64_t)next.rlim_max != values[i] ||
		    next.rlim_max == RLIM_INFINITY || getrlimit(resources[i], &old) ||
		    next.rlim_max > old.rlim_cur || next.rlim_max > old.rlim_max ||
		    setrlimit(resources[i], &next) || getrlimit(resources[i], &actual) ||
		    actual.rlim_cur != next.rlim_cur || actual.rlim_max != next.rlim_max)
			return -1;
	}
	return 0;
}
/* Only nv_entry's privately qualified fixed root daemon role reaches this
 * callback. OpenBSD8.0 kern_resource.c:245-290 permits root hard-limit raises
 * but may clamp successful DATA/STACK/NOFILE sets. Exact reread is mandatory.
 * The later login-class/effective profile is a separate false qualification. */
static int resolver_limits(void *s, const struct nv_limit *l)
{
	int i;
	const int resources[] = {RLIMIT_DATA, RLIMIT_STACK, RLIMIT_NOFILE, RLIMIT_CORE};
	struct rlimit old, next, actual;
	uint64_t values[4];
	(void)s;
	if (!l || getuid() != 0 || geteuid() != 0 || getgid() != 0 || getegid() != 0 ||
	    !l->data || !l->stack || l->data > NV_RESOLVER_MAX ||
	    l->stack > NV_RESOLVER_MAX - l->data || l->nofile < 4 ||
	    l->nofile >= INT64_MAX || l->fsize) return -1;
	values[0] = l->data; values[1] = l->stack; values[2] = l->nofile; values[3] = 0;
	for (i = 0; i < 4; ++i) {
		next.rlim_cur = next.rlim_max = (rlim_t)values[i];
		if ((uint64_t)next.rlim_max != values[i] || next.rlim_max == RLIM_INFINITY ||
		    getrlimit(resources[i], &old) || setrlimit(resources[i], &next) ||
		    getrlimit(resources[i], &actual) || actual.rlim_cur != next.rlim_cur ||
		    actual.rlim_max != next.rlim_max) return -1;
	}
	return 0;
}
static int leaf(void *s, enum nv_role role, const char *current, const char *final)
{
	const char *want = nv_final_promises(role);
	(void)s;
	if (!want || !current || !final || strcmp(current, "stdio exec") ||
	    strcmp(final, want)) return -1;
#if defined(__OpenBSD__)
	return pledge(current, final);
#else
	/* Never emulate or execute a host restriction in a portable source test. */
	return -1;
#endif
}
static int execute(void *s, const char *name, char *const *argv, char *const *env)
{
	(void)s;
	return execve(name, argv, env);
}
const struct nv_ops nv_system_ops = {NULL, qualification, identity, descriptors, shared, image, limits, leaf, execute, resolver_limits};
