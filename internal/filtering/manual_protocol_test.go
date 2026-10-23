// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"strings"
	"testing"
)

func TestManualChannelBindingAndRole(t *testing.T) {
	b := ManualBinding{Binding: Binding{Policy: strings.Repeat("a", 64), Incarnation: "one", Generation: 8}, Base: 7, Manual: testArtifact("").SHA256, Catalog: testArtifact("NVFILTER2\n")}
	h := ManualHello{Version: 1, Binding: b, Reference: "one", Principal: "admin"}
	var out bytes.Buffer
	if WriteManualHello(&out, h) != nil {
		t.Fatal("valid hello refused")
	}
	if got, e := ReadManualHello(bytes.NewReader(out.Bytes())); e != nil || got != h {
		t.Fatal("hello changed")
	}
	if _, e := ReadWorkerRequest(bytes.NewReader(out.Bytes())); e == nil {
		t.Fatal("manual channel accepted as feed request")
	}
	for _, fault := range []string{"none", "stale", "suffix", "double", "feed", "name", "action"} {
		t.Run(fault, func(t *testing.T) {
			r := ManualResponse{Version: 1, Binding: b, Kind: "Edit", Edit: &ManualEdit{Name: "ads.example.", Action: "block"}}
			expected := b
			switch fault {
			case "stale":
				expected.Base--
			case "name":
				r.Edit.Name = "ADS.example."
			case "action":
				r.Edit.Action = "allow"
			}
			var frame bytes.Buffer
			e := WriteManualResponse(&frame, r)
			if fault == "name" || fault == "action" {
				if e == nil {
					t.Fatal("invalid edit written")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			data := append([]byte(nil), frame.Bytes()...)
			switch fault {
			case "suffix":
				data = append(data, 'x')
			case "double":
				data = append(data, data...)
			case "feed":
				copy(data, workerMagic)
			}
			got, e := ReadManualResponse(bytes.NewReader(data), expected)
			if fault == "none" {
				if e != nil || got.Edit == nil || *got.Edit != *r.Edit {
					t.Fatal("valid edit changed")
				}
			} else if e == nil {
				t.Fatal("wrong binding/framing/role accepted")
			}
		})
	}
}

func FuzzManualMessage(f *testing.F) {
	b := ManualBinding{Binding: Binding{Policy: strings.Repeat("a", 64), Incarnation: "one", Generation: 8}, Base: 7, Manual: testArtifact("").SHA256, Catalog: testArtifact("NVFILTER2\n")}
	var seed bytes.Buffer
	_ = WriteManualResponse(&seed, ManualResponse{Version: 1, Binding: b, Kind: "Edit", Edit: &ManualEdit{Name: "ads.example.", Action: "block"}})
	f.Add(seed.Bytes())
	f.Add([]byte("NVMANU1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 40000 {
			return
		}
		_, _ = ReadManualHello(bytes.NewReader(data))
		_, _ = ReadManualResponse(bytes.NewReader(data), b)
	})
}
