// SPDX-License-Identifier: BSD-3-Clause
//go:build !darwin && !openbsd

package adminauth

func RunInitialPublicationEnrollment() error { return ErrNativeQualification }
