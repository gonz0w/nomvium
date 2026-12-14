// SPDX-License-Identifier: BSD-3-Clause
package feedfetch

import (
	"context"
	"io"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Worker is the fixed one-request F implementation. Its channel is supplied
// only by the original-child source entry. It cannot read manual/private DNS
// state or issue native operations. Manifest/Binding are not authority tokens.
func Worker(ctx context.Context, channel io.ReadWriter, outputs [filtering.MaxSources]io.Writer) error {
	return worker(ctx, channel, outputs, PrepareHTTPS)
}

type feedInput struct {
	ctx    context.Context
	reader io.Reader
}

func (r feedInput) Read(p []byte) (int, error) {
	if err := filtering.ContextErr(r.ctx); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func worker(ctx context.Context, channel io.ReadWriter, outputs [filtering.MaxSources]io.Writer, prepare func(context.Context, []filtering.EnrolledSource, [filtering.MaxSources]io.Writer) (filtering.Manifest, error)) error {
	if ctx == nil || channel == nil || prepare == nil {
		return filtering.ErrInput
	}
	request, e := filtering.ReadWorkerRequest(feedInput{ctx, channel})
	if err := filtering.ContextErr(ctx); err != nil {
		return err
	}
	if e != nil {
		return e
	}
	m, e := prepare(ctx, request.Sources, outputs)
	if err := filtering.ContextErr(ctx); err != nil {
		return err
	}
	response := filtering.WorkerResponse{Version: 1, Binding: request.Binding, Kind: "Rejected"}
	if e == nil {
		response.Kind = "Compiled"
		response.Manifest = &m
	}
	if err := filtering.WriteWorkerResponse(feedOutput{ctx, channel}, response); err != nil {
		return err
	}
	// A known feed rejection is a normally retired worker with a typed negative
	// result. No error/response body/provider string is sent to P or a log.
	// A late write cannot be retracted. Withhold successful worker exit.
	return filtering.ContextErr(ctx)
}
