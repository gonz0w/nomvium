// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func filterHelloFixture() filtering.ManualHello {
	return filtering.ManualHello{Version: 1, Binding: filtering.ManualBinding{Binding: filtering.Binding{Policy: strings.Repeat("a", 64), Incarnation: "filter-a", Generation: 8}, Base: 7, Manual: publisherDigest(nil), Catalog: filtering.Artifact{Bytes: 10, SHA256: strings.Repeat("b", 64)}}, Reference: "public-fixture-policy", Principal: "admin"}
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
			e := runFilterManualCLI(b, strings.NewReader(text+"\n"+string(body)), &reply, hello)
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
