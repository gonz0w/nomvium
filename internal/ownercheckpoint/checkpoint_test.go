// SPDX-License-Identifier: BSD-3-Clause
package ownercheckpoint_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"sync"
	"testing"

	cp "github.com/gonz0w/nomvium/internal/ownercheckpoint"
)

// These typed uint64 fields preserve MaxUint64 without JSON float conversion.
type literalSummary struct {
	Incarnation             string
	Generation              uint64
	PolicyDigest            string
	Phase                   cp.Phase
	IntendedRevision        string
	HasAck                  bool
	AckGeneration           uint64
	AckRevision             string
	AckReceiptDigest        string
	HasPending              bool
	PendingGeneration       uint64
	PendingIntendedRevision string
	PendingBaseRevision     string
	PendingZones            []string
}

type candidate struct {
	Error     string
	ExportHex *string `json:"export_hex"`
	Summary   *literalSummary
}

type fixture struct {
	Name      string
	InputHex  string `json:"input_hex"`
	Error     string
	ExportHex *string `json:"export_hex"`
	Summary   *literalSummary
	Startup   *candidate
}

type packet struct {
	Schema               string
	Cases                []fixture
	ReceiverExpectations map[string]struct {
		ExportHex    *string `json:"export_hex"`
		Summary      literalSummary
		StartupError string `json:"startup_error"`
	} `json:"receiver_expectations"`
}

func loadPacket(t testing.TB, path string, limit int64, schema string, count int) packet {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		t.Fatal("bounded fixture read failed")
	}
	var p packet
	if json.Unmarshal(b, &p) != nil || p.Schema != schema || len(p.Cases) != count {
		t.Fatal("invalid independent fixture")
	}
	return p
}

func fixtures(t testing.TB) packet {
	t.Helper()
	p := loadPacket(t, "testdata/independent.json", 4<<20, "nomvium-owner-checkpoint-independent-v1", 80)
	addendum := loadPacket(t, "testdata/boundary-addendum.json", 65536, "nomvium-owner-checkpoint-postimplementation-v1", 1)
	p.Cases = append(p.Cases, addendum.Cases...)
	return p
}

func decode(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal("bad literal hex")
	}
	return b
}

func projected(s cp.Summary) literalSummary {
	return literalSummary{s.Incarnation, s.Generation, hex.EncodeToString(s.PolicyDigest[:]), s.Phase, s.IntendedRevision, s.HasAck, s.AckGeneration, s.AckRevision, hex.EncodeToString(s.AckReceiptDigest[:]), s.HasPending, s.PendingGeneration, s.PendingIntendedRevision, s.PendingBaseRevision, s.PendingZones}
}

func expectedError(s string) error {
	switch s {
	case "":
		return nil
	case "input":
		return cp.ErrInput
	case "limit":
		return cp.ErrLimit
	case "exhausted":
		return cp.ErrExhausted
	default:
		panic("invalid fixed fixture error")
	}
}

func TestIndependentLiterals(t *testing.T) {
	p := fixtures(t)
	valid := 0
	for _, f := range p.Cases {
		t.Run(f.Name, func(t *testing.T) {
			input := decode(t, f.InputHex)
			c, err := cp.Parse(input)
			if err != expectedError(f.Error) {
				t.Fatalf("parse error: %v want %v", err, expectedError(f.Error))
			}
			if err != nil {
				if c != nil {
					t.Fatal("refusal returned partial data")
				}
				return
			}
			valid++
			if c == nil || f.ExportHex == nil || f.Summary == nil || f.Startup == nil {
				t.Fatal("missing valid value or expectations")
			}
			want := decode(t, *f.ExportHex)
			checkOriginal := func() {
				t.Helper()
				if !bytes.Equal(c.Export(), want) || !reflect.DeepEqual(projected(c.Summary()), *f.Summary) {
					t.Fatal("export/complete summary differs from frozen independent literals")
				}
			}
			checkOriginal()
			for range 2 {
				next, e := cp.StageStartup(c)
				if e != expectedError(f.Startup.Error) {
					t.Fatal("startup error differs from independent literal")
				}
				if e != nil {
					if next != nil {
						t.Fatal("exhaustion returned candidate")
					}
				} else {
					if next == nil || !bytes.Equal(next.Export(), decode(t, *f.Startup.ExportHex)) || !reflect.DeepEqual(projected(next.Summary()), *f.Startup.Summary) {
						t.Fatal("startup candidate differs from frozen bytes/complete summary")
					}
				}
				checkOriginal()
			}
			for i := range input {
				input[i] ^= 0xff
			}
			checkOriginal()
			export := c.Export()
			for i := range export {
				export[i] ^= 0xff
			}
			checkOriginal()
			view := c.Summary()
			view.PolicyDigest[0] ^= 0xff
			view.AckReceiptDigest[0] ^= 0xff
			if len(view.PendingZones) > 0 {
				view.PendingZones[0] = "changed"
			}
			copyValue := *c
			if !bytes.Equal(copyValue.Export(), want) {
				t.Fatal("value copy lost immutable data")
			}
			_, _ = cp.StageStartup(&copyValue)
			copyValue = cp.Checkpoint{}
			if copyValue.Export() != nil {
				t.Fatal("zero copied wrapper retained data")
			}
			checkOriginal()
		})
	}
	if valid != 10 {
		t.Fatal("valid fixture count changed")
	}
	for name, c := range map[string]*cp.Checkpoint{"nil_checkpoint": nil, "zero_checkpoint": {}} {
		want := p.ReceiverExpectations[name]
		if want.ExportHex != nil || c.Export() != nil || !reflect.DeepEqual(projected(c.Summary()), want.Summary) {
			t.Fatal("invalid receiver export/summary mismatch")
		}
		if next, err := cp.StageStartup(c); next != nil || err != expectedError(want.StartupError) {
			t.Fatal("invalid receiver startup mismatch")
		}
	}
}

func TestConcurrentImmutableViews(t *testing.T) {
	for _, f := range fixtures(t).Cases {
		if f.Name != "recovery_ack_distinct_catalog" {
			continue
		}
		c, err := cp.Parse(decode(t, f.InputHex))
		if err != nil {
			t.Fatal(err)
		}
		want, nextWant := decode(t, *f.ExportHex), decode(t, *f.Startup.ExportHex)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 10 {
					next, e := cp.StageStartup(c)
					if e != nil || !bytes.Equal(c.Export(), want) || !bytes.Equal(next.Export(), nextWant) || !reflect.DeepEqual(projected(c.Summary()), *f.Summary) {
						t.Error("concurrent immutable view/candidate mismatch")
						return
					}
					view := c.Summary()
					view.PendingZones[0] = "changed"
				}
			})
		}
		wg.Wait()
		return
	}
	t.Fatal("missing concurrency fixture")
}

func FuzzCheckpoint(f *testing.F) {
	for _, fixture := range fixtures(f).Cases {
		f.Add(decode(f, fixture.InputHex))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > 196609 {
			t.Skip()
		}
		check := func(in []byte) {
			c, err := cp.Parse(in)
			if err != nil {
				if c != nil || !(errors.Is(err, cp.ErrInput) || errors.Is(err, cp.ErrLimit)) {
					t.Fatal("nonfixed refusal/partial object")
				}
				return
			}
			if c == nil || !bytes.Equal(c.Export(), in) {
				t.Fatal("accepted noncanonical input")
			}
			before := c.Export()
			next, err := cp.StageStartup(c)
			if err != nil {
				if err != cp.ErrExhausted || next != nil {
					t.Fatal("invalid startup refusal")
				}
			} else {
				if _, err := cp.Parse(next.Export()); err != nil {
					t.Fatal("invalid startup encoding")
				}
			}
			if !bytes.Equal(c.Export(), before) {
				t.Fatal("startup mutated original")
			}
		}
		check(in)
		// Also fuzz payload decoding: ordinary byte mutations almost always
		// invalidate the public checksum and stop at framing. Reframe/reseal a
		// separate bounded copy; retain the original framing/refusal campaign.
		const magic = "nomvium-owner-checkpoint-v1\n"
		if len(in) >= len(magic)+4+sha256.Size && len(in) <= 196608 {
			sealed := bytes.Clone(in)
			copy(sealed, magic)
			end := len(sealed) - sha256.Size
			binary.BigEndian.PutUint32(sealed[len(magic):], uint32(end-len(magic)-4))
			h := sha256.New()
			h.Write([]byte("nomvium-owner-checkpoint-checksum-v1\n"))
			h.Write(sealed[:end])
			copy(sealed[end:], h.Sum(nil))
			check(sealed)
		}
	})
}
