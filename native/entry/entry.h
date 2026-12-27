/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef NOMVIUM_ENTRY_H
#define NOMVIUM_ENTRY_H
#include <stdint.h>

#define NV_ENTRY_MAX UINT64_C(134217727)
#define NV_ENTRY_LEASE "/var/db/nomvium-publication/install.lock"
#define NV_ENTRY_PATH "/usr/local/libexec/nomvium-entry"
#define NV_OWNER_MAX UINT64_C(33554432)
#define NV_RESOLVER_MAX UINT64_C(268435456)
enum nv_role { NV_P, NV_M, NV_CHECK, NV_NSD, NV_UNBOUND, NV_FILTER_P, NV_FEED, NV_FILTER_M, NV_FILTER_CONTROL, NV_RESOLVER_OWNER, NV_RESOLVER_DAEMON, NV_ROLES };
struct nv_limit { uint64_t data, stack, nofile, fsize; };
/* Private installed qualification input, never decoded from argv/environment.
 * No production issuer exists. Limits alone do not qualify resident closure. */
struct nv_profile {
	uint32_t uid, gid;
	uint64_t closed_peak;
	const char *zone;
	const char *digest[NV_ROLES];
	struct nv_limit limits[NV_ROLES];
	/* Dedicated complete daemon peak, never the generic entry/leaf cap. */
	uint64_t resolver_peak;
};
struct nv_ops {
	void *state;
	int (*qualification)(void *, enum nv_role, const struct nv_profile *);
	int (*identity)(void *, enum nv_role, const struct nv_profile *);
	int (*descriptors)(void *, enum nv_role);
	int (*shared_lease)(void *);
	int (*image)(void *, const char *, const char *);
	int (*limits)(void *, const struct nv_limit *);
	int (*leaf)(void *, enum nv_role, const char *, const char *);
	int (*execute)(void *, const char *, char *const *, char *const *);
	int (*resolver_limits)(void *, const struct nv_limit *);
};
extern const char *const nv_targets[NV_ROLES];
const char *nv_final_promises(enum nv_role);
int nv_entry(int, char **, const struct nv_profile *, const struct nv_ops *);
extern const struct nv_ops nv_system_ops;
#endif
