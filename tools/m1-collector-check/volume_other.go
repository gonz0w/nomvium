// SPDX-License-Identifier: BSD-3-Clause
//go:build !openbsd

package main

import "errors"

func volumeCapacity(string) (capacity, error) {
	return capacity{}, errors.New("capacity requires an OpenBSD collector mount")
}
