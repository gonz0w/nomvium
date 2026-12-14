// SPDX-License-Identifier: BSD-3-Clause
//go:build (darwin || openbsd) && !nomvium_publisher

package adminauth

import (
	"context"
	"os"
	"runtime"
	"sync/atomic"

	"github.com/gonz0w/nomvium/internal/filtering"
)

type filterManagementQualification interface {
	admission(*os.File) error
	pairing(filtering.ManualHello) error
}
type filterManagementInvocation struct {
	input         *os.File
	channel       *publisherManagementRaw
	qualification filterManagementQualification
	hello         filtering.ManualHello
	bootstrap     *Bootstrap
	used          atomic.Bool
}

var filterManagementAttempted atomic.Bool
var filterManagementRetained atomic.Pointer[filterManagementInvocation]

// Fixed source startup reuses the existing raw inherited-fd implementation.
// Native admission precedes all ownership/bootstrap/secret access; failure after
// admission retains this same invocation and never retries a close/fd number.
func prepareInstalledFilterManagement(ctx context.Context, q filterManagementQualification, input *os.File) (i *filterManagementInvocation, result error) {
	if ctx == nil || filtering.ContextErr(ctx) != nil || runtime.GOOS != "openbsd" || q == nil || input == nil || q.admission(input) != nil {
		return nil, ErrNativeQualification
	}
	if !filterManagementAttempted.CompareAndSwap(false, true) {
		return filterManagementRetained.Load(), ErrUnavailable
	}
	i = &filterManagementInvocation{input: input, qualification: q, channel: &publisherManagementRaw{}}
	filterManagementRetained.Store(i)
	fail := func() (*filterManagementInvocation, error) { i.used.Store(true); return i, ErrUnavailable }
	if i.channel.prepare() != nil {
		return fail()
	}
	h, e := filtering.ReadManualHello(filterStageReader{ctx, i.channel})
	if e != nil || filtering.ContextErr(ctx) != nil || q.pairing(h) != nil || filtering.ContextErr(ctx) != nil {
		return fail()
	}
	i.hello = h
	i.bootstrap, e = StartBootstrap()
	if e != nil || filtering.ContextErr(ctx) != nil {
		return fail()
	}
	return i, nil
}
func (i *filterManagementInvocation) run(ctx context.Context) (result error) {
	if i == nil || ctx == nil || filtering.ContextErr(ctx) != nil || filterManagementRetained.Load() != i || !i.used.CompareAndSwap(false, true) || i.qualification.admission(i.input) != nil || i.qualification.pairing(i.hello) != nil {
		return ErrNativeQualification
	}
	defer func() {
		if i.channel.Close() != nil {
			result = ErrUnavailable
		}
	}()
	return runFilterManualCLI(ctx, i.bootstrap, i.input, i.channel, i.hello)
}
