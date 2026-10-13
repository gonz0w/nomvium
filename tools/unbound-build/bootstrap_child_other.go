// SPDX-License-Identifier: BSD-3-Clause
//go:build !openbsd

package main

import "errors"

func bootstrapSelfChildNative(bootstrapMode) error {
	return errors.New("bootstrap self-child requires disposable OpenBSD qualification")
}
