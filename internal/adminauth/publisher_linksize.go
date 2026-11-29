// SPDX-License-Identifier: BSD-3-Clause
//go:build nomvium_linksize && nomvium_publisher && (darwin || openbsd)

package adminauth

// Analysis-only: preserve actual transaction/OS adapter linker references. These
// functions are values, never calls; init unconditionally aborts before main.
// The resulting image is neither installable nor an admission/qualification API.
func init() {
	panic([2]any{prepareInstalledPublisher, (*publisherInstalledInvocation).run})
}
