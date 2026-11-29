// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_linksize && !nomvium_publisher && (darwin || openbsd)

package adminauth

// Analysis-only closure of real installed startup/authenticated management. Abort
// before main; no secret read, owner open or private function invocation occurs.
func init() {
	panic([2]any{prepareInstalledPublisherManagement, (*publisherManagementInvocation).run})
}
