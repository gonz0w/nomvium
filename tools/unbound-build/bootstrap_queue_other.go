// SPDX-License-Identifier: BSD-3-Clause
//go:build !openbsd

package main

import "errors"

func nativeBootstrapBindings() (bootstrapOps, error) {
	return bootstrapOps{}, errors.New("native bootstrap requires qualified OpenBSD bindings")
}
