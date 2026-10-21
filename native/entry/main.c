/* SPDX-License-Identifier: BSD-3-Clause */
#include "entry.h"

int main(int argc, char **argv)
{
	/* No installed qualification issuer exists. In particular no command-line
	 * flag, policy JSON, environment or numeric memory table enables this. */
	return nv_entry(argc, argv, 0, &nv_system_ops);
}
