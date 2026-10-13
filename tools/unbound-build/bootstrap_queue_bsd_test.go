// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package main

import (
	"syscall"
	"testing"
)

func TestBootstrapQueueValidation(t *testing.T) {
	// Synthetic profile uses the reviewed OpenBSD header reference, not host adoption.
	const receiptFlag uint16 = 0x0040
	profile := bootstrapQueueProfile{note: syscall.NOTE_EXIT, receiptFflags: 0, receiptFlag: receiptFlag, receiptFlags: syscall.EV_ERROR, exitFlags: syscall.EV_ADD | syscall.EV_CLEAR | receiptFlag | syscall.EV_EOF | syscall.EV_ONESHOT}
	reg := bootstrapEvent{Ident: 123, Filter: syscall.EVFILT_PROC, Flags: syscall.EV_ERROR, TokenMatches: true}
	exit := bootstrapEvent{Ident: 123, Filter: syscall.EVFILT_PROC, Flags: profile.exitFlags, Fflags: profile.note, TokenMatches: true}
	for _, receipt := range []bool{true, false} {
		name := "event"
		v := exit
		if receipt {
			name = "receipt"
			v = reg
		}
		t.Run(name, func(t *testing.T) {
			if e := bootstrapValidateQueue(profile, 123, receipt, 1, [2]bootstrapEvent{v}); e != nil {
				t.Fatal(e)
			}
			for _, field := range []string{"count-negative", "count-missing", "count-extra", "count-wide", "filter", "token", "flags", "fflags", "data", "ident"} {
				t.Run(field, func(t *testing.T) {
					bad := v
					n := 1
					switch field {
					case "count-negative":
						n = -1
					case "count-missing":
						n = 0
					case "count-extra":
						n = 2
					case "count-wide":
						n = 3
					case "filter":
						bad.Filter = syscall.EVFILT_READ
					case "token":
						bad.TokenMatches = false
					case "flags":
						bad.Flags ^= syscall.EV_ERROR
					case "fflags":
						bad.Fflags ^= 1
					case "data":
						bad.Data = 17
					case "ident":
						bad.Ident = 456
					}
					e := bootstrapValidateQueue(profile, 123, receipt, n, [2]bootstrapEvent{bad})
					// Event PID/data range is independently checked by the owner. A missing
					// event is pending, unlike a missing registration receipt.
					pending := !receipt && (field == "count-missing" || field == "data" || field == "ident")
					if pending && e != nil || !pending && e == nil {
						t.Fatalf("%s receipt=%t: %v", field, receipt, e)
					}
				})
			}
		})
	}
}
