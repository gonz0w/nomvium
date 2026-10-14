/* SPDX-License-Identifier: BSD-3-Clause */
/* Reviewed internal registry. A vector is not an execution/ownership capability. */
#ifndef NOMVIUM_BOOTSTRAP_REGISTRY_H
#define NOMVIUM_BOOTSTRAP_REGISTRY_H
static const char *const nv_boot_vectors[12][13] = {
 {"./fixture","zero",0},
 {"./fixture","nonzero",0},
 {"./fixture","alias",0},
 {"/usr/bin/cc","-std=c99","-O2","-Wall","-Wextra","-Werror","-MD","-MF","supervisor.d","supervisor.c","-o","supervisor-replay",0},
 {"./fixture","negative",0},
 {"./fixture","minimum",0},
 {"./fixture","maximum",0},
 {"./fixture","effective-uid",0},
 {"./fixture","signal",0},
 {"./fixture","pending",0},
 {"./fixture","pending",0},
 {"/usr/bin/cc","-std=c99","-O2","-Wall","-Wextra","-Werror","-MD","-MF","probe.d","probe.c","-o","probe",0}
};
#endif
