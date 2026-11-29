// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import "runtime"

var managementRecords recordOwnerCell

// StartRecordOwner composes fixed protected inputs with the already-ready sole
// Bootstrap. Source wiring does not qualify activation or native durability.
func StartRecordOwner() (*RecordOwner, error) {
	if runtime.GOOS != "openbsd" {
		return nil, ErrUnavailable
	}
	b, err := CurrentBootstrap()
	if err != nil {
		return nil, err
	}
	return managementRecords.start(b, productionOwnerFiles(), runtime.GOOS)
}

// EnrollReviewState is an explicit offline source path. It accepts no request
// catalog, creates no credential/lock/parent and starts no service or owner.
// Actual enrollment/activation requires separate operator/native admission.
func EnrollReviewState() error {
	if runtime.GOOS != "openbsd" {
		return ErrUnavailable
	}
	b, err := CurrentBootstrap()
	if err != nil {
		return err
	}
	return managementRecords.enroll(b, productionOwnerFiles(), runtime.GOOS)
}

func (c *recordOwnerCell) enroll(b *Bootstrap, files ownerFiles, target string) error {
	c.mu.Lock()
	if c.starting {
		c.mu.Unlock()
		return ErrBusy
	}
	if c.attempted || c.retired {
		c.mu.Unlock()
		return ErrInitialized
	}
	c.attempted, c.starting = true, true
	c.mu.Unlock()
	var s *recordStore
	err := ErrUnavailable
	if target == "openbsd" && files != nil && b.Authentication() != nil && b.Authentication().state != nil {
		s, err = loadRecordSeed(b, files)
	}
	if err == nil {
		c.mu.Lock()
		admitted := !c.retired
		c.mu.Unlock()
		if admitted {
			err = s.commit()
		} else {
			err = ErrUnavailable
		}
	}
	if s != nil {
		if !s.closeStartup() {
			err = ErrUnavailable
		}
		s.closeLock()
		if s.uncertain {
			err = ErrUnavailable
		}
	}
	c.mu.Lock()
	c.store, c.starting = s, false
	retired := c.retired
	c.mu.Unlock()
	if err != nil || retired {
		return ErrUnavailable
	}
	return nil
}

// StartReviewManagement wires the real one-attempt Bootstrap, durable owner and
// owner-aware application. It does not bind a listener or provision transport.
func StartReviewManagement(authority string) (*HTTPHandler, *RecordOwner, error) {
	if !httpAuthority(authority) {
		return nil, nil, ErrInput
	}
	b, err := StartBootstrap()
	if err != nil {
		return nil, nil, err
	}
	o, err := StartRecordOwner()
	if err != nil {
		return nil, nil, err
	}
	h, err := NewRecordHTTPHandler(b, o, authority)
	if err != nil {
		o.Retire()
		return nil, nil, err
	}
	return h, o, nil
}
