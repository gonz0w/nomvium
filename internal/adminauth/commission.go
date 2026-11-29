// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import "runtime"

// The original installer's never-started target, exact OpenBSD8.0 package/account/
// input custody and native enrollment cleanup have not been qualified. No argv,
// environment, supplied FD, file receipt or policy field can open this gate.
const freshCommissionNativeQualified = false

// RunFreshCommission is the fixed nonroot management-role commissioning step.
// The installer must already have placed the existing protected policy, exact
// manual-only initial catalog, verifier and empty permanent lock. This reuses
// the real Bootstrap and durable enrollment; it creates no credential, account,
// directory, publisher/filter acknowledgement, DNS state or service. PREPARED
// means generation1 intended state with no native acknowledgement, never Ready
// to serve DNS. Existing state/next or uncertain cleanup refuses and is retained.
func RunFreshCommission() error {
	if !freshCommissionNativeQualified || runtime.GOOS != "openbsd" {
		return ErrNativeQualification
	}
	if _, err := StartBootstrap(); err != nil {
		return err
	}
	return EnrollReviewState()
}
