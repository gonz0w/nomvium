// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"github.com/gonz0w/nomvium/internal/filtering"
)

// No production issuer exists. The existing resolver owner must additionally
// qualify one worker, exact guard/config/allocator behavior, the actual active
// and disabled standby roles and the adopted old-encoded-reply boundary. Neither
// parsed slots nor the legacy stricter settlement interface silently supply it.
type filterStockResolverSettlement interface {
	filterResolverSettlement
	stockProfile(*filterStore) error
}

func (n *filterResolverNative) stockAdmission(s *filterStore) error {
	q, ok := n.settlement.(filterStockResolverSettlement)
	if !ok || s == nil || s.policy == nil || s.policy.ResolverMode != filtering.StockResolverMode || !s.state.resolverSlots(s.policy) {
		return ErrNativeQualification
	}
	return q.stockProfile(s)
}
