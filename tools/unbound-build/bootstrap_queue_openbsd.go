// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"runtime"
	"syscall"
)

// Unwired native factory. Compilation is not installed ABI/owner qualification.
func nativeBootstrapBindings() (bootstrapOps, error) {
	if runtime.GOARCH != "amd64" {
		return bootstrapOps{}, errors.New("bootstrap qualification targets OpenBSD/amd64")
	}
	return bootstrapQueueBindings(bootstrapQueueProfile{note: syscall.NOTE_EXIT, receiptFflags: 0, receiptFlags: syscall.EV_ERROR, exitFlags: syscall.EV_ADD | syscall.EV_CLEAR | syscall.EV_RECEIPT | syscall.EV_EOF | syscall.EV_ONESHOT})
}
