// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func filterHelloFixture() filtering.ManualHello {
	return filtering.ManualHello{Version: 1, Binding: filtering.ManualBinding{Binding: filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "filter-a", Generation: 8}, Base: 7, Manual: publisherDigest(nil), Catalog: filtering.Artifact{Bytes: 10, SHA256: strings.Repeat("b", 64)}}, Reference: "public-fixture-policy", Principal: "admin"}
}

type cancelCLIReply struct {
	writer io.Writer
	cancel context.CancelFunc
}

func (w cancelCLIReply) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	w.cancel()
	return n, err
}

func TestFilterManualCLICancellation(t *testing.T) {
	for _, point := range []string{"nil-context", "before-input", "secret-fragment", "secret-end", "login", "edit-fragment", "edit-end", "admission", "reply", "logout", "logout-unknown"} {
		testFilterInterrupt(t, point, point != "nil-context", func(t *testing.T, ctx context.Context, cancel context.CancelFunc) {
			m, provider, bootstrap, _ := httpFixture(t, map[string]any{})
			provider.arrange(int64(0), []string{"zero", "all255"})
			hello := filterHelloFixture()
			request := filterManualInput{Version: 1, Current: hello.Binding, Edit: filtering.ManualEdit{Name: "ads.example.", Action: "remove"}}
			body, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			raw := publicPattern("ascending")
			secret := base64.RawURLEncoding.EncodeToString(raw[:]) + "\n"
			input := &cancelCLIInput{reader: strings.NewReader(secret + string(body))}
			if point == "nil-context" {
				ctx = nil
			}
			if point == "before-input" {
				cancel()
			}
			if point == "secret-fragment" || point == "secret-end" {
				input.fragment = point == "secret-fragment"
				input.cancel = cancel
			}
			var editInput *cancelCLIInput
			if point == "edit-fragment" || point == "edit-end" || point == "logout-unknown" {
				editInput = &cancelCLIInput{reader: bytes.NewReader(body), cancel: cancel, fragment: point == "edit-fragment"}
				if point == "logout-unknown" {
					editInput.cancel = func() { cancel(); provider.arrange("error", nil) }
				}
				input.reader = io.MultiReader(strings.NewReader(secret), editInput)
			}
			if point == "login" {
				entropy := m.state.entropy
				m.state.entropy = func(p []byte) error { err := entropy(p); cancel(); return err }
			}
			if point == "admission" {
				clock := m.state.clock
				m.state.clock = func() (int64, error) {
					if m.state.serial != 0 {
						cancel()
					}
					return clock()
				}
			}
			var reply bytes.Buffer
			if point == "logout" {
				clock := m.state.clock
				m.state.clock = func() (int64, error) {
					if reply.Len() != 0 {
						cancel()
					}
					return clock()
				}
			}
			var output io.Writer = &reply
			if point == "reply" {
				output = cancelCLIReply{&reply, cancel}
			}
			err = runFilterManualCLI(ctx, bootstrap, input, output, hello)
			wantErr := ErrCLIUnavailable
			if point == "logout-unknown" {
				wantErr = ErrCLILogoutUnknown
			}
			if err != wantErr {
				t.Fatalf("wrong canceled outcome: %v", err)
			}
			if point != "reply" && point != "logout" && reply.Len() != 0 {
				t.Fatal("canceled command sent a response")
			}
			if (point == "reply" || point == "logout") && reply.Len() == 0 {
				t.Fatal("write cancellation was not exercised")
			}
			wantReads := 1
			if point == "nil-context" || point == "before-input" {
				wantReads = 0
			}
			if (point == "nil-context" || point == "before-input" || strings.HasPrefix(point, "secret-") || point == "login") && input.reads != wantReads {
				t.Fatalf("continued input: %d", input.reads)
			}
			if editInput != nil && editInput.reads != 1 {
				t.Fatalf("continued canceled edit: %d", editInput.reads)
			}
			wantSerial := uint64(1)
			if point == "nil-context" || point == "before-input" || strings.HasPrefix(point, "secret-") {
				wantSerial = 0
			}
			if m.state.serial != wantSerial || m.state.authenticated != 0 {
				t.Fatal("wrong login/work lifecycle")
			}
			for _, row := range m.state.rows {
				if row.serial != 0 {
					t.Fatal("canceled CLI session not logged out")
				}
			}
			if bytes.Contains(reply.Bytes(), []byte(strings.TrimSpace(secret))) {
				t.Fatal("credential sent to parent")
			}
		})
	}
}

func TestFilterAuthenticatedManualHandler(t *testing.T) {
	for _, fault := range []string{"none", "wrong-secret", "stale", "invalid-edit", "wrong-principal", "wrong-reference"} {
		t.Run(fault, func(t *testing.T) {
			m, p, b, _ := httpFixture(t, map[string]any{})
			p.arrange(int64(0), []string{"zero", "all255"})
			hello := filterHelloFixture()
			request := filterManualInput{Version: 1, Current: hello.Binding, Edit: filtering.ManualEdit{Name: "ads.example.", Action: "remove"}}
			secret := publicPattern("ascending")
			text := base64.RawURLEncoding.EncodeToString(secret[:])
			switch fault {
			case "wrong-secret":
				text = strings.Repeat("A", 43)
			case "stale":
				request.Current.Base--
			case "invalid-edit":
				request.Edit.Action = "allow"
			case "wrong-principal":
				hello.Principal = "other"
			case "wrong-reference":
				hello.Reference = "other"
			}
			body, _ := json.Marshal(request)
			var reply bytes.Buffer
			e := runFilterManualCLI(context.Background(), b, strings.NewReader(text+"\n"+string(body)), &reply, hello)
			if fault == "none" {
				if e != nil {
					t.Fatal(e)
				}
				r, e := filtering.ReadManualResponse(&reply, hello.Binding)
				if e != nil || r.Kind != "Edit" || r.Edit == nil || *r.Edit != request.Edit {
					t.Fatal("wrong authenticated bounded response")
				}
			} else if e == nil {
				t.Fatal("invalid request admitted")
			}
			if m.state.authenticated != 0 {
				t.Fatal("CLI session not logged out")
			}
			if bytes.Contains(reply.Bytes(), []byte(text)) {
				t.Fatal("credential sent to parent")
			}
		})
	}
	if RunFilterManagement(context.Background(), strings.NewReader("")) == nil {
		t.Fatal("installed M activated")
	}
}
