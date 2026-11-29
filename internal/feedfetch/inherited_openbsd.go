//go:build openbsd && nomvium_filter_source

// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// The source executable has no positive native role/FD/leaf/resource issuer.
// Parsed frames, fd shape or a build flag cannot change this immutable gate.
func feedNativeQualified() bool { return false }
func RunInheritedSource() (result error) {
	if !feedNativeQualified() {
		return filtering.ErrInput
	}
	var held [9]*os.File
	defer func() {
		for i := len(held) - 1; i >= 0; i-- {
			if held[i] != nil {
				if held[i].Close() != nil {
					result = filtering.ErrInput
				}
			}
		}
	}()
	for i := range held {
		held[i] = os.NewFile(uintptr(i+3), "nomvium-inherited-feed")
		if held[i] == nil {
			return filtering.ErrInput
		}
	}
	var outputs [filtering.MaxSources]io.Writer
	for i := range outputs {
		outputs[i] = held[i+1]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	return Worker(ctx, held[0], outputs)
}
