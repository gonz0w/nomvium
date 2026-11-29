// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Synthetic child premise only. No installed issuer or host fd3 is used.
type filterCancelQualification struct{ cancel context.CancelFunc }

func (filterCancelQualification) admission(*os.File) error { return nil }
func (q filterCancelQualification) pairing(filtering.ManualHello) error {
	q.cancel()
	return nil
}

func TestFilterManagementInvocationCarriesCancellation(t *testing.T) {
	m, p, b, _ := httpFixture(t, map[string]any{})
	p.arrange(int64(0), []string{"zero", "all255"})
	hello := filterHelloFixture()
	request := filterManualInput{Version: 1, Current: hello.Binding, Edit: filtering.ManualEdit{Name: "ads.example.", Action: "remove"}}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	raw := publicPattern("ascending")
	input, err := os.Create(filepath.Join(t.TempDir(), "public-pattern-input"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := input.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err = input.WriteString(base64.RawURLEncoding.EncodeToString(raw[:]) + "\n" + string(body)); err != nil {
		t.Fatal(err)
	}
	if _, err = input.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channel := &managementRawFixture{}
	invocation := &filterManagementInvocation{input: input, channel: &publisherManagementRaw{calls: channel.calls()},
		qualification: filterCancelQualification{cancel}, bootstrap: b, hello: hello}
	previous := filterManagementRetained.Swap(invocation)
	t.Cleanup(func() { filterManagementRetained.Store(previous) })
	err = invocation.run(ctx)
	offset, seekErr := input.Seek(0, io.SeekCurrent)
	if err == nil || seekErr != nil || offset != 0 || channel.writes != 0 || channel.closes != 1 || m.state.serial != 0 || m.state.authenticated != 0 {
		t.Fatalf("canceled child performed management work: err=%v offset=%d writes=%d closes=%d serial=%d", err, offset, channel.writes, channel.closes, m.state.serial)
	}
}
