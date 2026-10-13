// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"errors"
	"runtime"
	"syscall"
)

// Go 1.27.1 omits EV_RECEIPT from OpenBSD syscall constants. This private
// reference comes from sys/sys/event.h at 21612d574e55a35b18163a15163dd95c2f2db152
// (SHA-256 0bcea5f4c0e52ae2b761d6842c742dcdd8be25d4e5f330d8e8e95f4a5351eab1).
// Independently authenticate the installed value/behavior before native use.
const bootstrapOpenBSDReceiptFlag uint16 = 0x0040

// Unwired native factory. Compilation is not installed ABI/owner qualification.
func nativeBootstrapBindings() (bootstrapOps, error) {
	if runtime.GOARCH != "amd64" {
		return bootstrapOps{}, errors.New("bootstrap qualification targets OpenBSD/amd64")
	}
	return bootstrapQueueBindings(bootstrapQueueProfile{note: syscall.NOTE_EXIT, receiptFflags: 0, receiptFlag: bootstrapOpenBSDReceiptFlag, receiptFlags: syscall.EV_ERROR, exitFlags: syscall.EV_ADD | syscall.EV_CLEAR | bootstrapOpenBSDReceiptFlag | syscall.EV_EOF | syscall.EV_ONESHOT})
}
