/* SPDX-License-Identifier: BSD-3-Clause */
#include "entry.h"
#include <stddef.h>
#include <string.h>

const char *const nv_targets[NV_ROLES] = {
	"/usr/local/libexec/nomvium-publisher",
	"/usr/local/libexec/nomvium-management",
	"/usr/local/sbin/nsd-checkzone", "/usr/local/sbin/nsd-control",
	"/usr/local/sbin/unbound-control",
	"/usr/local/libexec/nomvium-filter-publisher",
	"/usr/local/libexec/nomvium-feed-updater",
 "/usr/local/libexec/nomvium-filter-management"
};
static const char *const roles[NV_ROLES] = {
	"publisher", "management", "checkzone", "nsd-control", "unbound-control",
	"filter-publisher", "feed-updater", "filter-management"
};
const char *nv_final_promises(enum nv_role r)
{
	static const char *const promises[NV_ROLES] = {
		NULL, "stdio rpath wpath cpath flock", "stdio rpath",
		"stdio rpath inet unix", "stdio rpath inet unix", NULL, "stdio rpath inet", "stdio rpath"
	};
	return r > NV_P && r < NV_ROLES ? promises[r] : NULL;
}
static int hex(const char *s)
{
	size_t i;
	if (!s || strlen(s) != 64) return 0;
	for (i = 0; i < 64; ++i)
		if (!((s[i] >= '0' && s[i] <= '9') ||
		    (s[i] >= 'a' && s[i] <= 'f'))) return 0;
	return 1;
}
static int serial(const char *s)
{
	uint64_t n = 0;
	if (!s || !*s || *s == '0' || strlen(s) > 10) return 0;
	for (; *s; ++s) {
		if (*s < '0' || *s > '9') return 0;
		n = n * 10 + (unsigned)(*s - '0');
	}
	return n <= UINT32_MAX;
}
static int arguments(enum nv_role r, int n, char **a, const struct nv_profile *p)
{
	if (r == NV_FILTER_P) return n == 0 || (n == 1 && !strcmp(a[0], "--manual"));
	if (r == NV_P || r == NV_M || r == NV_FEED || r == NV_FILTER_M) return n == 0;
	if (!p->zone || strlen(p->zone) < 2 || strlen(p->zone) > 253) return 0;
	if (r == NV_CHECK)
		return n == 2 && !strcmp(a[0], p->zone) &&
		    !strcmp(a[1], "/var/nsd/zones/nomvium.zone.next");
	if (r == NV_UNBOUND)
		return n == 4 && !strcmp(a[0], "-c") &&
		    !strcmp(a[1], "/var/unbound/etc/unbound.conf") &&
		    !strcmp(a[2], "flush_zone") && !strcmp(a[3], p->zone);
	if (r != NV_NSD || n < 4 || strcmp(a[0], "-c") ||
	    strcmp(a[1], "/var/nsd/etc/nsd.conf")) return 0;
	if (n == 4) return !strcmp(a[2], "nomvium_status") && hex(a[3]);
	return n == 7 && !strcmp(a[2], "nomvium_begin") &&
	    !strcmp(a[3], p->zone) && serial(a[4]) && hex(a[5]) && hex(a[6]);
}
int nv_entry(int argc, char **argv, const struct nv_profile *p, const struct nv_ops *o)
{
	enum nv_role r;
	int i, first, end, root_role;
	char *target_argv[9];
	/* No inherited PATH, loader variables, Go flags, secrets or locale. */
	char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin",
	    "LANG=C", NULL};
	if (!p || !o || !o->qualification || !o->identity || !o->descriptors || !o->shared_lease ||
	    !o->image || !o->limits || !o->leaf || !o->execute || !argv || argc < 2 || argc > 9 ||
	    !argv[0] || strcmp(argv[0], NV_ENTRY_PATH) || argv[argc] ||
	    !p->uid || !p->gid || !p->closed_peak || p->closed_peak > NV_ENTRY_MAX)
		return 78;
	for (i = 1; i < argc; ++i)
		if (!argv[i] || strlen(argv[i]) > 512) return 78;
	for (r = NV_P; r < NV_ROLES; ++r)
		if (!strcmp(argv[1], roles[r])) break;
	if (r == NV_ROLES || !arguments(r, argc - 2, argv + 2, p)) return 78;
	/* Separate profile families: NSD grants do not populate or authorize F.
	 * A filter profile likewise needs no private-zone grant. */
	first = r >= NV_FILTER_P ? NV_FILTER_P : NV_P;
	end = r >= NV_FILTER_P ? NV_ROLES : NV_FILTER_P;
	root_role = r == NV_P || r == NV_FILTER_P;
	for (i = first; i < end; ++i) {
		uint64_t d = p->limits[i].data, s = p->limits[i].stack;
		if (!hex(p->digest[i]) || !d || !s || d > p->closed_peak ||
		    s > p->closed_peak - d || p->limits[i].nofile < 4 ||
		    p->limits[i].nofile >= INT64_MAX ||
		    (i == NV_FEED ? (p->limits[i].nofile < 12 ||
		    p->limits[i].fsize != UINT64_C(8388608)) : p->limits[i].fsize != 0)) return 78;
	}
	if (o->qualification(o->state, r, p) || o->identity(o->state, r, p) ||
	    o->descriptors(o->state, r)) return 78;
	/* Only P acquires/retains the root lease. Child entry is within P's
	 * qualified installed lifetime and must never receive that descriptor. */
	if (root_role && o->shared_lease(o->state)) return 78;
	if (o->image(o->state, nv_targets[r], p->digest[r]) ||
	    o->limits(o->state, &p->limits[r])) return 78;
	target_argv[0] = (char *)nv_targets[r];
	for (i = 2; i < argc; ++i) target_argv[i-1] = argv[i];
	target_argv[argc-1] = NULL;
	/* All limits and target validation precede the restriction. P keeps its
	 * fixed child-owner duties. Each leaf gets final promises at target exec,
	 * with no unconfined target startup or post-exec self-pledge window. */
	if (!root_role && o->leaf(o->state, r, "stdio exec", nv_final_promises(r)))
		return 78;
	/* Successful exec cannot return. A fixture returns failure after recording
	 * the call; there is no fork, fallback executable or success return. */
	(void)o->execute(o->state, nv_targets[r], target_argv, env);
	return 78;
}
