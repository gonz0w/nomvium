// SPDX-License-Identifier: BSD-3-Clause
package bootstrapauthority

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type handoffReader func([]byte) (int, error)

func (f handoffReader) Read(p []byte) (int, error) { return f(p) }

type handoffWriter func([]byte) (int, error)

func (f handoffWriter) Write(p []byte) (int, error) { return f(p) }

func TestAuthorityIOPreservesReadAndOriginalDeadline(t *testing.T) {
	for _, operation := range []string{"digest", "archive", "copy"} {
		t.Run(operation, func(t *testing.T) {
			original := errors.New("actual read failure")
			deadline := errors.New("original deadline after read")
			read := false
			reader := handoffReader(func(p []byte) (int, error) {
				read = true
				copy(p, "data")
				return 4, original
			})
			check := func() error {
				if read {
					return deadline
				}
				return nil
			}
			var e error
			switch operation {
			case "digest":
				_, _, e = digestWithCheck(reader, 8, check)
			case "archive":
				r := checkedReader{r: reader, max: 8, check: check}
				_, e = r.Read(make([]byte, 8))
			case "copy":
				e = checkedCopy(io.Discard, reader, 8, check)
			}
			if !errors.Is(e, original) || !errors.Is(e, deadline) {
				t.Fatal("read/original deadline lost", e)
			}
		})
	}
}

func TestAuthorityCopyGuardsEachShortReadAndWrite(t *testing.T) {
	t.Run("short-read", func(t *testing.T) {
		reads := 0
		deadline := errors.New("original short-read deadline")
		r := handoffReader(func(p []byte) (int, error) {
			reads++
			p[0] = 'x'
			return 1, nil
		})
		var out bytes.Buffer
		e := checkedCopy(&out, r, 8, func() error {
			if reads > 0 {
				return deadline
			}
			return nil
		})
		if !errors.Is(e, deadline) || reads != 1 || out.Len() != 0 {
			t.Fatal("late read consumed more input or published bytes", reads, out.Len(), e)
		}
	})
	for _, mode := range []string{"error", "short"} {
		t.Run("write-"+mode, func(t *testing.T) {
			original := errors.New("actual write failure")
			deadline := errors.New("original write deadline")
			wrote := false
			w := handoffWriter(func(p []byte) (int, error) {
				wrote = true
				if mode == "short" {
					return len(p) - 1, nil
				}
				return 0, original
			})
			e := checkedCopy(w, bytes.NewReader([]byte("data")), 4, func() error {
				if wrote {
					return deadline
				}
				return nil
			})
			want := original
			if mode == "short" {
				want = io.ErrShortWrite
			}
			if !errors.Is(e, want) || !errors.Is(e, deadline) {
				t.Fatal("write/original deadline lost", e)
			}
		})
	}
}

func TestAuthorityCopyRejectsNegativeLength(t *testing.T) {
	if e := checkedCopy(io.Discard, bytes.NewReader(nil), -1, func() error { return nil }); e == nil {
		t.Fatal("negative byte allowance accepted")
	}
}

func TestCheckedArchiveFailureSurvivesFullChunkConsumption(t *testing.T) {
	original := errors.New("actual full-chunk read failure")
	calls := 0
	r := &checkedReader{max: 8, check: func() error { return nil }, r: handoffReader(func(p []byte) (int, error) {
		calls++
		if calls > 1 {
			return 0, io.EOF
		}
		return copy(p, "data"), original
	})}
	var data [4]byte
	// ReadFull can consume these bytes and suppress a simultaneous error.
	// The required final drain must recover it without another source read.
	if n, e := io.ReadFull(r, data[:]); e != nil || n != 4 {
		t.Fatal(n, e)
	}
	if _, e := io.Copy(io.Discard, r); !errors.Is(e, original) || calls != 1 || r.total != 4 {
		t.Fatal("full-chunk error erased or failed read retried", calls, r.total, e)
	}
}

func TestAuthorityCopyHandlesExactShortEOFAndInvalidCallbacks(t *testing.T) {
	for _, mode := range []string{"short", "exact-eof", "early-eof", "no-progress", "negative-read", "wide-read", "negative-write", "wide-write", "nil-reader", "nil-writer", "nil-guard", "wide-bound"} {
		t.Run(mode, func(t *testing.T) {
			data := []byte("data")
			at := 0
			var out bytes.Buffer
			var r io.Reader = handoffReader(func(p []byte) (int, error) {
				if mode == "no-progress" {
					return 0, nil
				}
				if mode == "negative-read" {
					return -1, nil
				}
				if mode == "wide-read" {
					return len(p) + 1, nil
				}
				n := copy(p, data[at:])
				if mode == "short" {
					n = min(n, 1)
				}
				if mode == "early-eof" {
					return min(n, 1), io.EOF
				}
				at += n
				if mode == "exact-eof" {
					return n, io.EOF
				}
				return n, nil
			})
			var w io.Writer = handoffWriter(func(p []byte) (int, error) {
				if mode == "negative-write" {
					return -1, nil
				}
				if mode == "wide-write" {
					return len(p) + 1, nil
				}
				return out.Write(p)
			})
			check := func() error { return nil }
			n := int64(len(data))
			switch mode {
			case "nil-reader":
				r = nil
			case "nil-writer":
				w = nil
			case "nil-guard":
				check = nil
			case "wide-bound":
				n = 2<<30 + 1
			}
			e := checkedCopy(w, r, n, check)
			if mode == "short" || mode == "exact-eof" {
				if e != nil || !bytes.Equal(out.Bytes(), data) {
					t.Fatal("bounded complete read changed", out.String(), e)
				}
			} else if e == nil {
				t.Fatal("invalid callback/bound accepted")
			}
		})
	}
}

func FuzzAuthorityCopy(f *testing.F) {
	f.Add([]byte("public input"), byte(0), byte(0), uint16(12))
	f.Add([]byte("x"), byte(1), byte(2), uint16(1))
	f.Fuzz(func(t *testing.T, input []byte, readMode, writeMode byte, count uint16) {
		if len(input) > 4096 {
			return
		}
		at, calls := 0, 0
		var out bytes.Buffer
		deadline := errors.New("bounded fuzz I/O guard")
		r := handoffReader(func(p []byte) (int, error) {
			switch readMode % 6 {
			case 1:
				return 0, nil
			case 2:
				return -1, io.ErrUnexpectedEOF
			case 3:
				return len(p) + 1, io.ErrUnexpectedEOF
			}
			if at == len(input) {
				return 0, io.EOF
			}
			if readMode%6 == 4 {
				p = p[:min(1, len(p))]
			}
			n := copy(p, input[at:])
			at += n
			if readMode%6 == 5 {
				return n, io.EOF
			}
			return n, nil
		})
		w := handoffWriter(func(p []byte) (int, error) {
			switch writeMode % 4 {
			case 1:
				return -1, io.ErrClosedPipe
			case 2:
				return len(p) + 1, nil
			case 3:
				return 0, nil
			}
			return out.Write(p)
		})
		e := checkedCopy(w, r, int64(count), func() error {
			calls++
			if calls > 128 {
				return deadline
			}
			return nil
		})
		if calls > 129 {
			t.Fatal("copy escaped bounded guard", calls)
		}
		if e == nil && (int(count) > len(input) || out.Len() != int(count) || !bytes.Equal(out.Bytes(), input[:count])) {
			t.Fatal("copy claimed an incomplete/changed output")
		}
	})
}
