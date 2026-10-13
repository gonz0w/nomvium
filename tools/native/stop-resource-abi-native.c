/* SPDX-License-Identifier: BSD-3-Clause */
/* Unwired inert research source; installed inputs/owner/native ABI unqualified. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error This resource ABI source requires authenticated native OpenBSD amd64 inputs
#endif
#include <sys/types.h>
#include <sys/resource.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "stop-resource-abi.h"

typedef char nv_resource_abi_int[CHAR_BIT == 8 && sizeof(int) * CHAR_BIT == 32 ? 1 : -1];
typedef char nv_resource_abi_limit[sizeof(rlim_t) * CHAR_BIT == 64 &&
    (rlim_t)-1 > (rlim_t)0 ? 1 : -1];
typedef char nv_resource_abi_layout[sizeof(struct rlimit) > 0 &&
    sizeof(struct rlimit) <= 65536 ? 1 : -1];
typedef char nv_resource_abi_selector[RLIMIT_NOFILE >= 0 &&
    RLIMIT_NOFILE <= INT32_MAX ? 1 : -1];
typedef char nv_resource_abi_bound_RLIM_INFINITY[sizeof(RLIM_INFINITY) * CHAR_BIT <= 64 &&
    RLIM_INFINITY > 0 ? 1 : -1];
typedef char nv_resource_abi_bound_RLIM_SAVED_CUR[sizeof(RLIM_SAVED_CUR) * CHAR_BIT <= 64 &&
    RLIM_SAVED_CUR > 0 ? 1 : -1];
typedef char nv_resource_abi_bound_RLIM_SAVED_MAX[sizeof(RLIM_SAVED_MAX) * CHAR_BIT <= 64 &&
    RLIM_SAVED_MAX > 0 ? 1 : -1];

static ssize_t
nv_resource_abi_native_write(void *arg, const char *record, size_t length)
{
    (void)arg;
    return write(STDOUT_FILENO, record, length);
}
/* Only initialized local types/members, installed macros and one fixed write.
 * No main/CLI/PID/resource input, getrlimit/setrlimit or process observation.
 * Future owner must authenticate include/tool/source/artifact/kernel and the
 * held FD1/completion-stop/cleanup route before any native interpretation. */
int
nv_stop_resource_abi_native(struct nv_resource_abi_result *out)
{
    struct rlimit limits;
    int integer = -1;
    rlim_t limit = (rlim_t)-1;
    uint64_t facts[NV_RESOURCE_ABI_FACTS] = {0};
    memset(&limits, 0, sizeof(limits));
    facts[NV_RESOURCE_ABI_CHAR_BITS] = CHAR_BIT;
    facts[NV_RESOURCE_ABI_INT_BITS] = sizeof(integer) * CHAR_BIT;
    facts[NV_RESOURCE_ABI_INT_SIGNED] = integer > 0 ? 0 : 1;
    facts[NV_RESOURCE_ABI_RLIM_T_BITS] = sizeof(limit) * CHAR_BIT;
    facts[NV_RESOURCE_ABI_RLIM_T_SIGNED] = limit > 0 ? 0 : 1;
    facts[NV_RESOURCE_ABI_RLIMIT_NOFILE] = (uint64_t)RLIMIT_NOFILE;
    facts[NV_RESOURCE_ABI_RLIMIT_STRUCT_BYTES] = (uint64_t)sizeof(limits);
    facts[NV_RESOURCE_ABI_RLIM_INFINITY] = (uint64_t)RLIM_INFINITY;
    facts[NV_RESOURCE_ABI_RLIM_SAVED_CUR] = (uint64_t)RLIM_SAVED_CUR;
    facts[NV_RESOURCE_ABI_RLIM_SAVED_MAX] = (uint64_t)RLIM_SAVED_MAX;
#define NV_RESOURCE_FIELD(key, member) do { \
    limits.member = -1; \
    facts[NV_RESOURCE_ABI_##key##_OFFSET] = (uint64_t)offsetof(struct rlimit, member); \
    facts[NV_RESOURCE_ABI_##key##_BYTES] = (uint64_t)sizeof(limits.member); \
    facts[NV_RESOURCE_ABI_##key##_SIGNED] = limits.member > 0 ? 0 : 1; \
} while (0)
    NV_RESOURCE_FIELD(CUR, rlim_cur);
    NV_RESOURCE_FIELD(MAX, rlim_max);
#undef NV_RESOURCE_FIELD
    return nv_resource_abi_run(facts, nv_resource_abi_native_write, NULL, out);
}
