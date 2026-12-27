/* SPDX-License-Identifier: BSD-3-Clause */
#include "entry.h"
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static const char hash[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static int system_limits_mode;
static int system_descriptors_mode;
static int system_resolver_mode;
struct fixture { int stage, fail, execs, pledges; enum nv_role role; };
static int qualification(void *v, enum nv_role r, const struct nv_profile *p)
{
	struct fixture *f = v;
	(void)r; (void)p;
	return f->fail == 99 ? -1 : 0;
}
static int step(struct fixture *f) { return ++f->stage == f->fail ? -1 : 0; }
static int identity(void *v, enum nv_role r, const struct nv_profile *p)
{
	struct fixture *f = v;
	assert(p->uid == 1000 && p->gid == 1000);
	f->role = r;
	return step(f);
}
static int descriptors(void *v, enum nv_role r)
{
	struct fixture *f = v;
	int err;
	assert(r == f->role && f->stage == 1);
	err = step(f);
	return err || !system_descriptors_mode ? err : nv_system_ops.descriptors(NULL, r);
}
static int shared(void *v)
{
	struct fixture *f = v;
	assert((f->role == NV_P || f->role == NV_FILTER_P || f->role == NV_RESOLVER_OWNER) && f->stage == 2);
	return step(f);
}
static int image(void *v, const char *name, const char *digest)
{
	struct fixture *f = v;
	assert(!strcmp(name, nv_targets[f->role]) && !strcmp(digest, hash));
	assert(f->stage == (f->role == NV_P || f->role == NV_FILTER_P || f->role == NV_RESOLVER_OWNER ? 3 : 2));
	return step(f);
}
static int limits(void *v, const struct nv_limit *l)
{
	int err;
	assert(l->data == 4096 && l->stack == 4096 && l->nofile == 64); /* Synthetic. */
	err = step(v);
	return err || !system_limits_mode ? err : nv_system_ops.limits(NULL, l);
}
static int resolver_limits(void *v, const struct nv_limit *l)
{
	struct fixture *f = v;
	int err;
	assert(f->role == NV_RESOLVER_DAEMON && f->stage == 3);
	err = step(f);
	return err || !system_resolver_mode ? err : nv_system_ops.resolver_limits(NULL, l);
}
static const char *const expected_promises[NV_ROLES] = {
	NULL, "stdio rpath wpath cpath flock", "stdio rpath",
	"stdio rpath inet unix", "stdio rpath inet unix", NULL, "stdio rpath inet", "stdio rpath", "stdio rpath unix", NULL, NULL
};
static int leaf(void *v, enum nv_role r, const char *current, const char *final)
{
	struct fixture *f = v;
	assert(r != NV_P && r != NV_FILTER_P && r == f->role && f->stage == 4);
	assert(!strcmp(current, "stdio exec") && !strcmp(final, expected_promises[r]));
	assert(!strstr(final, "proc") && !strstr(final, "exec") &&
	    !strstr(final, "id") && !strstr(final, "error"));
	++f->pledges;
	return step(f);
}
static int execute(void *v, const char *name, char *const *argv, char *const *env)
{
	struct fixture *f = v;
	assert(f->stage == (f->role == NV_RESOLVER_DAEMON ? 4 : 5) &&
	    f->pledges == (f->role != NV_P && f->role != NV_FILTER_P && f->role != NV_RESOLVER_OWNER && f->role != NV_RESOLVER_DAEMON));
	assert(!strcmp(name, nv_targets[f->role]) && !strcmp(argv[0], name));
	assert(!strcmp(env[0], "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin"));
	assert(!strcmp(env[1], "LANG=C"));
	if (f->role == NV_RESOLVER_DAEMON)
		assert(!strcmp(env[2], "LC_ALL=C") && !strcmp(env[3], "MALLOC_OPTIONS=X") && env[4] == NULL);
	else assert(env[2] == NULL);
	++f->execs;
	return step(f); /* Even a spurious zero return can never be applied success. */
}
static struct nv_profile profile(void)
{
	struct nv_profile p = {0};
	int i;
	p.uid = p.gid = 1000;
	p.closed_peak = 8192;
	p.resolver_peak = 8192;
	p.zone = "home.arpa.";
	for (i = 0; i < NV_ROLES; ++i) {
		p.digest[i] = hash;
		p.limits[i].data = p.limits[i].stack = 4096;
		p.limits[i].nofile = 64;
	}
	p.limits[NV_FEED].fsize = 8388608;
	return p;
}
/* Compile system.c with descriptor and get/set-limit syscalls redirected. No real
 * limit, exec, credential, closefrom, protected file or process effect is run. */
static int descriptor_calls, descriptor_low, descriptor_result, descriptor_errno;
static int descriptor_bad_fd3, descriptor_stat_calls, descriptor_option_calls;
static int descriptor_bad_run, descriptor_fcntl_calls;
int nv_fixture_fstat(int fd, struct stat *s)
{
	assert(fd >= 3 && fd < 12);
	++descriptor_stat_calls;
	if (fd >= 4) {
		memset(s,0,sizeof(*s)); s->st_mode=S_IFREG|0600; s->st_nlink=1;
		if(fd==7) {
			if(descriptor_bad_run==1) s->st_mode=S_IFSOCK|0600;
			if(descriptor_bad_run==2) s->st_uid=1000;
			if(descriptor_bad_run==3) s->st_nlink=2;
			if(descriptor_bad_run==4) s->st_size=1;
		}
		return 0;
	}
	if (descriptor_bad_fd3 == 1) return -1;
	memset(s, 0, sizeof(*s));
	s->st_mode = descriptor_bad_fd3 == 2 ? S_IFREG : S_IFSOCK;
	return 0;
}
int nv_fixture_fcntl(int fd,int command,...)
{
	assert(fd>=4 && fd<12 && command==F_GETFL);
	++descriptor_fcntl_calls;
	return descriptor_bad_run==5 && fd==7 ? O_RDONLY : O_WRONLY;
}
int nv_fixture_getsockopt(int fd, int level, int option, void *value, socklen_t *n)
{
	assert(fd == 3 && level == SOL_SOCKET && option == SO_TYPE && *n == sizeof(int));
	++descriptor_option_calls;
	if (descriptor_bad_fd3 == 3) return -1;
	*(int *)value = descriptor_bad_fd3 == 4 ? SOCK_DGRAM : SOCK_STREAM;
	if (descriptor_bad_fd3 == 5) *n = 0;
	return 0;
}
int nv_fixture_closefrom(int low)
{
	assert(low == descriptor_low);
	++descriptor_calls;
	errno = descriptor_errno;
	return descriptor_result;
}
static void check_descriptors(struct nv_profile *p, struct nv_ops *o, char *vectors[][10])
{
	static const struct { int result, error, accept; } cases[] = {
		{0, 0, 1}, {0, EINTR, 1}, {-1, EBADF, 1},
		{-1, EINTR, 0}, {-1, EIO, 0}, {-1, 0, 0}, {1, EBADF, 0}
	};
	struct fixture *f = o->state;
	size_t c;
	int role, n, bad;
	system_descriptors_mode = 1;
	for (role = 0; role < NV_ROLES; ++role) {
		for (n = 0; vectors[role][n]; ++n) {}
		for (c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
			memset(f, 0, sizeof(*f));
			descriptor_calls = descriptor_stat_calls = descriptor_option_calls = 0;
			descriptor_bad_fd3 = 0;
			descriptor_low = role == NV_FEED ? 12 : (role == NV_M || role == NV_FILTER_M) ? 4 : 3;
			descriptor_fcntl_calls=descriptor_bad_run=0;
			descriptor_result = cases[c].result; descriptor_errno = cases[c].error;
			assert(nv_entry(n, vectors[role], p, o) == 78);
			assert(descriptor_calls == 1);
			assert(descriptor_stat_calls == (role == NV_FEED ? 9 : (role == NV_M || role == NV_FILTER_M)));
			assert(descriptor_option_calls == (role == NV_M || role == NV_FILTER_M || role == NV_FEED));
			assert(descriptor_fcntl_calls == (role == NV_FEED ? 8 : 0));
			assert(f->execs == cases[c].accept);
			if (!cases[c].accept) assert(f->stage == 2 && f->pledges == 0);
		}
	}
	for(bad=1;bad<=5;++bad) {
		memset(f,0,sizeof(*f));descriptor_calls=descriptor_stat_calls=descriptor_option_calls=descriptor_fcntl_calls=0;
		descriptor_bad_fd3=0;descriptor_bad_run=bad;descriptor_low=12;
		assert(nv_entry(2,vectors[NV_FEED],p,o)==78);
		assert(f->stage==2 && !f->execs && !descriptor_calls && descriptor_stat_calls==5);
		assert(descriptor_fcntl_calls==(bad==5 ? 4 : 3));
	}
	descriptor_bad_run=0;
	for (bad = 1; bad <= 5; ++bad) {
		memset(f, 0, sizeof(*f));
		descriptor_calls = descriptor_stat_calls = descriptor_option_calls = 0;
		descriptor_bad_fd3 = bad;
		assert(nv_entry(2, vectors[NV_M], p, o) == 78);
		assert(descriptor_calls == 0 && descriptor_stat_calls == 1);
		assert(descriptor_option_calls == (bad >= 3));
		assert(f->stage == 2 && f->execs == 0 && f->pledges == 0);
	}
	system_descriptors_mode = 0;
	memset(f, 0, sizeof(*f));
}
static int limit_call, limit_fail, limit_mismatch, raising;
static uid_t fixture_uid;
static gid_t fixture_gid;
uid_t nv_fixture_getuid(void) { return fixture_uid; }
uid_t nv_fixture_geteuid(void) { return fixture_uid; }
gid_t nv_fixture_getgid(void) { return fixture_gid; }
gid_t nv_fixture_getegid(void) { return fixture_gid; }
static struct rlimit fake_limits[5];
int nv_fixture_getrlimit(int resource, struct rlimit *r)
{
	int i = resource == RLIMIT_DATA ? 0 : resource == RLIMIT_STACK ? 1 : resource == RLIMIT_NOFILE ? 2 : resource == RLIMIT_CORE ? 3 : 4;
	assert(resource == RLIMIT_DATA || resource == RLIMIT_STACK || resource == RLIMIT_NOFILE || resource == RLIMIT_CORE || resource==RLIMIT_FSIZE);
	if (++limit_call == limit_fail) return -1;
	*r = fake_limits[i];
	if (limit_call == limit_mismatch) ++r->rlim_max;
	return 0;
}
int nv_fixture_setrlimit(int resource, const struct rlimit *r)
{
	int i = resource == RLIMIT_DATA ? 0 : resource == RLIMIT_STACK ? 1 : resource == RLIMIT_NOFILE ? 2 : resource == RLIMIT_CORE ? 3 : 4;
	rlim_t want = resource == RLIMIT_CORE ? 0 : resource == RLIMIT_NOFILE ? 64 : resource==RLIMIT_FSIZE ? 8388608 : 4096;
	assert(resource == RLIMIT_DATA || resource == RLIMIT_STACK || resource == RLIMIT_NOFILE || resource == RLIMIT_CORE || resource==RLIMIT_FSIZE);
	assert(r->rlim_cur == want && r->rlim_max == want && (!raising || system_resolver_mode));
	if (++limit_call == limit_fail) return -1;
	fake_limits[i] = *r;
	return 0;
}
/* Expected dedicated root-only raises, exact reread and unchanged old-role
 * lower-only refusal. All UID/limit leaves are intercepted, NOT native proof. */
static void check_resolver_limits(void)
{
	struct nv_limit l = {4096, 4096, 64, 0}, bad;
	int fail, mismatch;
	system_resolver_mode = 1;
	for (fail = 0; fail <= 12; ++fail) {
		limit_call = limit_mismatch = 0; limit_fail = fail; raising = 1;
		fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 2048;
		fake_limits[1] = fake_limits[2] = fake_limits[3] = fake_limits[0];
		assert((nv_system_ops.resolver_limits(NULL, &l) == 0) == (fail == 0));
		assert(limit_call == (fail ? fail : 12));
	}
	for (mismatch = 3; mismatch <= 12; mismatch += 3) {
		limit_call = limit_fail = 0; limit_mismatch = mismatch;
		fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 2048;
		fake_limits[1] = fake_limits[2] = fake_limits[3] = fake_limits[0];
		assert(nv_system_ops.resolver_limits(NULL, &l) != 0 && limit_call == mismatch);
	}
	limit_call = limit_fail = limit_mismatch = 0;
	fixture_uid = 1000;
	assert(nv_system_ops.resolver_limits(NULL, &l) != 0 && !limit_call);
	fixture_uid = 0; fixture_gid = 1000;
	assert(nv_system_ops.resolver_limits(NULL, &l) != 0 && !limit_call);
	fixture_gid = 0;
	bad = l; bad.data = NV_RESOLVER_MAX;
	assert(nv_system_ops.resolver_limits(NULL, &bad) != 0 && !limit_call);
	system_resolver_mode = raising = 0;
}
static void check_limits(void)
{
	struct nv_limit l = {4096, 4096, 64, 0};
	int fail, mismatch;
	for (fail = 0; fail <= 12; ++fail) {
		limit_call = limit_mismatch = raising = 0;
		limit_fail = fail;
		fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 8192;
		fake_limits[1] = fake_limits[0];
		fake_limits[2] = fake_limits[0];
		fake_limits[3] = fake_limits[0];
		assert((nv_system_ops.limits(NULL, &l) == 0) == (fail == 0));
		assert(limit_call == (fail ? fail : 12));
		if (!fail) {
			assert(fake_limits[2].rlim_cur == fake_limits[2].rlim_max);
			assert(!(fake_limits[2].rlim_max > 0 &&
			    fake_limits[2].rlim_cur < fake_limits[2].rlim_max - 1));
			assert(fake_limits[3].rlim_cur == 0 && fake_limits[3].rlim_max == 0);
		}
	}
	for (mismatch = 3; mismatch <= 12; mismatch += 3) {
		limit_call = limit_fail = 0;
		limit_mismatch = mismatch;
		fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 8192;
		fake_limits[1] = fake_limits[2] = fake_limits[3] = fake_limits[0];
		assert(nv_system_ops.limits(NULL, &l) != 0 && limit_call == mismatch);
	}
	limit_call = limit_mismatch = 0;
	raising = 1;
	fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 2048;
	assert(nv_system_ops.limits(NULL, &l) != 0 && limit_call == 1);
	limit_call = raising = 0;
	fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 8192;
	fake_limits[1] = fake_limits[0];
	fake_limits[2].rlim_cur = fake_limits[2].rlim_max = 32;
	assert(nv_system_ops.limits(NULL, &l) != 0 && limit_call == 7);
	/* F's per-file cap is enforced in the actual redirected system adapter. */
	l.fsize=8388608;
	for(fail=0;fail<=15;++fail) {
		limit_call=limit_mismatch=raising=0;limit_fail=fail;
		fake_limits[0].rlim_cur=fake_limits[0].rlim_max=8192;
		fake_limits[1]=fake_limits[2]=fake_limits[3]=fake_limits[0];
		fake_limits[4].rlim_cur=fake_limits[4].rlim_max=16777216;
		assert((nv_system_ops.limits(NULL,&l)==0)==(fail==0));
		assert(limit_call==(fail ? fail : 15));
	}
}
int main(void)
{
	assert(!strcmp(nv_targets[NV_CHECK], "/usr/local/sbin/nsd-checkzone"));
	assert(!strcmp(nv_targets[NV_NSD], "/usr/local/sbin/nsd-control"));
	struct fixture f = {0};
	struct nv_ops o = {&f, qualification, identity, descriptors, shared, image, limits, leaf, execute, resolver_limits};
	struct nv_profile p = profile(), bad;
	char *vectors[][10] = {
		{NV_ENTRY_PATH, "publisher", NULL},
		{NV_ENTRY_PATH, "management", NULL},
		{NV_ENTRY_PATH, "checkzone", "home.arpa.", "/var/nsd/zones/nomvium.zone.next", NULL},
		{NV_ENTRY_PATH, "nsd-control", "-c", "/var/nsd/etc/nsd.conf", "nomvium_status", (char *)hash, NULL},
		{NV_ENTRY_PATH, "unbound-control", "-c", "/var/unbound/etc/unbound.conf", "flush_zone", "home.arpa.", NULL},
		{NV_ENTRY_PATH, "filter-publisher", NULL},
		{NV_ENTRY_PATH, "feed-updater", NULL},
		{NV_ENTRY_PATH, "filter-management", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "list_auth_zones", NULL},
		{NV_ENTRY_PATH, "resolver-owner", NULL},
		{NV_ENTRY_PATH, "resolver-daemon", "-d", "-p", "-c", "/var/unbound/etc/unbound.conf", NULL},
		{NV_ENTRY_PATH, "nsd-control", "-c", "/var/nsd/etc/nsd.conf", "nomvium_begin", "home.arpa.", "4294967295", (char *)hash, (char *)hash, NULL},
		{NV_ENTRY_PATH, "filter-publisher", "--manual", NULL},
		{NV_ENTRY_PATH, "filter-publisher", "--initial", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "local_zone", ".", "refuse", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "rpz_disable", "nomvium-rpz-a.", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "rpz_enable", "nomvium-rpz-b.", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "auth_zone_reload", "nomvium-rpz-a.", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "flush_requestlist", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "flush_zone", ".", NULL},
		{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "local_zone_remove", ".", NULL}
	};
	int i, n, fail;
	for (i = 0; i < (int)(sizeof(vectors) / sizeof(vectors[0])); ++i) {
		for (n = 0; vectors[i][n]; ++n) {}
		for (fail = 0; fail <= 6; ++fail) {
			memset(&f, 0, sizeof(f));
			f.fail = fail;
			assert(nv_entry(n, vectors[i], &p, &o) == 78);
			assert(f.execs == (fail == 0 || fail == 6 || (i == NV_RESOLVER_DAEMON && fail == 5)));
		}
	}
	for (i = 0; i < 10; ++i) {
		memset(&f, 0, sizeof(f));
		bad = p;
		switch (i) {
		case 0: bad.closed_peak = NV_ENTRY_MAX + 1; break;
		case 1: bad.closed_peak = 0; break;
		case 2: bad.uid = 0; break;
		case 3: bad.gid = 0; break;
		case 4: bad.limits[0].data = 0; break;
		case 5: bad.limits[0].stack = UINT64_MAX; break;
		case 6: bad.digest[0] = "bad"; break;
		case 7: bad.limits[0].data = 8192; break;
		case 8: bad.limits[0].nofile = 0; break;
		case 9: bad.limits[0].nofile = INT64_MAX; break;
		}
		assert(nv_entry(2, vectors[0], &bad, &o) == 78 && f.stage == 0);
	}
	memset(&f, 0, sizeof(f));
	assert(nv_entry(2, vectors[0], NULL, &o) == 78 && f.stage == 0);
	f.fail = 99;
	assert(nv_entry(2, vectors[0], &p, &o) == 78 && f.stage == 0);
	assert(nv_entry(2, vectors[0], &p, &nv_system_ops) == 78);
	o.leaf = NULL;
	assert(nv_entry(2, vectors[0], &p, &o) == 78 && f.stage == 0);
	o.leaf = leaf;
	assert(nv_final_promises(NV_P) == NULL && nv_final_promises((enum nv_role)999) == NULL);
	for (i = 1; i < NV_ROLES; ++i) {
		if(i==NV_FILTER_P || i>=NV_RESOLVER_OWNER) assert(nv_final_promises((enum nv_role)i)==NULL);
		else assert(!strcmp(nv_final_promises((enum nv_role)i), expected_promises[i]));
	}
	check_descriptors(&p, &o, vectors);
	vectors[0][1] = "arbitrary-executable";
	assert(nv_entry(2, vectors[0], &p, &o) == 78 && f.stage == 0);
	vectors[NV_ROLES][6] = "4294967296";
	assert(nv_entry(9, vectors[NV_ROLES], &p, &o) == 78 && f.stage == 0);
	{
		char *denied[][10] = {
			{NV_ENTRY_PATH, "nsd-control", "-c", "/var/nsd/etc/nsd.conf", "reload", NULL},
			{NV_ENTRY_PATH, "nsd-control", "-c", "/var/nsd/etc/nsd.conf", "nomvium_status", "invalid", NULL},
			{NV_ENTRY_PATH, "nsd-control", "-c", "/var/nsd/etc/nsd.conf", "nomvium_begin", "other.arpa.", "42", (char *)hash, (char *)hash, NULL},
			{NV_ENTRY_PATH, "resolver-owner", "--start", NULL},
			{NV_ENTRY_PATH, "resolver-daemon", "-d", "-p", "-c", "/tmp/unbound.conf", NULL},
			{NV_ENTRY_PATH, "resolver-daemon", "-d", "-c", "/var/unbound/etc/unbound.conf", NULL}
		};
		for (i = 0; i < (int)(sizeof(denied) / sizeof(denied[0])); ++i) {
			for (n = 0; denied[i][n]; ++n) {}
			memset(&f, 0, sizeof(f));
			assert(nv_entry(n, denied[i], &p, &o) == 78 && f.stage == 0);
		}
	}
	/* Filter family is independent of a private NSD zone grant. */
	bad = p; bad.zone = NULL;
	memset(&f, 0, sizeof(f));
	assert(nv_entry(5, vectors[NV_FILTER_CONTROL], &bad, &o) == 78 && f.execs == 1);
	{
		char *denied[][8] = {
			{NV_ENTRY_PATH, "filter-control", "-c", "/tmp/unbound.conf", "list_auth_zones", NULL},
			{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "rpz_enable", "other.", NULL},
			{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "local_zone", ".", "transparent", NULL},
			{NV_ENTRY_PATH, "filter-control", "-c", "/var/unbound/etc/unbound.conf", "flush_zone", "home.arpa.", NULL}
		};
		for (i = 0; i < (int)(sizeof(denied) / sizeof(denied[0])); ++i) {
			for (n = 0; denied[i][n]; ++n) {}
			memset(&f, 0, sizeof(f));
			assert(nv_entry(n, denied[i], &p, &o) == 78 && f.stage == 0);
		}
	}
	check_limits();
	check_resolver_limits();
	/* A missing private q/callback, over-group bound or altered fixed daemon
	 * vector refuses before identity/descriptors/limits, never a generic raise. */
	memset(&f,0,sizeof(f)); f.fail=99;
	assert(nv_entry(6,vectors[NV_RESOLVER_DAEMON],&p,&o)==78 && !f.stage);
	f.fail=0; bad=p; bad.resolver_peak=NV_RESOLVER_MAX+1;
	assert(nv_entry(6,vectors[NV_RESOLVER_DAEMON],&bad,&o)==78 && !f.stage);
	bad=p; bad.closed_peak=NV_OWNER_MAX+1;
	assert(nv_entry(2,vectors[NV_RESOLVER_OWNER],&bad,&o)==78 && !f.stage);
	o.resolver_limits=NULL;
	assert(nv_entry(6,vectors[NV_RESOLVER_DAEMON],&p,&o)==78 && !f.stage);
	o.resolver_limits=resolver_limits;
	/* Connect the actual redirected system limit function to the entry engine.
	 * Every syscall error, including CORE, stops before pledge and target exec. */
	system_limits_mode = 1;
	for (fail = 1; fail <= 13; ++fail) {
		memset(&f, 0, sizeof(f));
		limit_call = raising = 0;
		limit_fail = fail <= 12 ? fail : 0;
		limit_mismatch = fail == 13 ? 12 : 0;
		fake_limits[0].rlim_cur = fake_limits[0].rlim_max = 8192;
		fake_limits[1] = fake_limits[2] = fake_limits[3] = fake_limits[0];
		assert(nv_entry(2, vectors[1], &p, &o) == 78);
		assert(f.execs == 0 && f.pledges == 0 && f.stage == 4);
	}
	puts("entry/descriptor/pledge engine and redirected limit syscalls passed; no native effects");
	return 0;
}
