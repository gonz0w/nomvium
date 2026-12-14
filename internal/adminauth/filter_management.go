// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"context"
	"io"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Installed M refuses before descriptor, bootstrap or secret access. The private
// original-parent/channel/leaf/profile qualification still has no native issuer.
func RunFilterManagement(context.Context, io.Reader) error { return ErrNativeQualification }

type filterManualInput struct {
	Version uint8                   `json:"v"`
	Current filtering.ManualBinding `json:"current"`
	Edit    filtering.ManualEdit    `json:"edit"`
}

// runFilterManualCLI is the actual authenticated one-request M handler. The
// qualified inherited-channel owner supplies hello; bytes alone cannot do so.
// Credentials stay in M. No HTTP handler, DNS command, file or listener is used.
func runFilterManualCLI(ctx context.Context, b *Bootstrap, input io.Reader, pair io.Writer, hello filtering.ManualHello) (result error) {
	if ctx == nil || filtering.ContextErr(ctx) != nil {
		return ErrCLIUnavailable
	}
	if b.Authentication() == nil || input == nil || pair == nil || !hello.Valid() || b.PolicyReference() != hello.Reference {
		return ErrNativeQualification
	}
	m := b.Authentication()
	if m.state == nil || m.state.principal != hello.Principal {
		return ErrNativeQualification
	}
	input = filterStageReader{ctx, input}
	pair = filterStageWriter{ctx, pair}
	reject := func() error {
		if filtering.ContextErr(ctx) != nil {
			return ErrCLIUnavailable
		}
		if filtering.WriteManualResponse(pair, filtering.ManualResponse{Version: 1, Binding: hello.Binding, Kind: "Rejected"}) != nil {
			return ErrUnavailable
		}
		return ErrCLIUnavailable
	}
	secret, e := readCLISecret(input)
	if e != nil || filtering.ContextErr(ctx) != nil {
		return reject()
	}
	session, e := m.Login(CLI, secret, nil)
	if e != nil {
		return reject()
	}
	identity := session.Context()
	defer func() {
		if m.Logout(identity) != nil {
			result = ErrCLILogoutUnknown
		} else if filtering.ContextErr(ctx) != nil {
			result = ErrCLIUnavailable
		}
	}()
	if filtering.ContextErr(ctx) != nil {
		return ErrCLIUnavailable
	}
	data, e := io.ReadAll(io.LimitReader(input, 4097))
	var request filterManualInput
	if e != nil || filtering.ContextErr(ctx) != nil || len(data) > 4096 || publisherJSON(data, 4096, &request) != nil || request.Version != 1 || request.Current != hello.Binding || m.Admit(identity, false) != nil {
		return reject()
	}
	response := filtering.ManualResponse{Version: 1, Binding: hello.Binding, Kind: "Edit", Edit: &request.Edit}
	// WriteManualResponse independently validates exact canonical name/action.
	// The only positive send occurs while this exact CLI session is live; P
	// additionally requires actual original-child exit and endpoint retirement.
	if filtering.ContextErr(ctx) != nil {
		return ErrCLIUnavailable
	}
	if e = filtering.WriteManualResponse(pair, response); e != nil {
		if filtering.ContextErr(ctx) != nil {
			return ErrCLIUnavailable
		}
		return e
	}
	return nil
}
