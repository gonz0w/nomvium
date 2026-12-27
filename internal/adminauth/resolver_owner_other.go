//go:build !openbsd && !darwin

// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"io"
)

// The resolver owner has no non-OpenBSD runtime or positive native issuer.
func RunResolverOwner(context.Context) error { return ErrNativeQualification }

func RunInitialFilterSeedPreparation() error                     { return ErrNativeQualification }
func RunInitialFilterEnrollment() error                          { return ErrNativeQualification }
func RunInitialFilterPublisher(context.Context, io.Writer) error { return ErrNativeQualification }
