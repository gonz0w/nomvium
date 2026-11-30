// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"syscall"
)

const (
	chunkBytes      = 256 * 1024
	headerBytes     = 17
	maxQuery        = 512
	maxReply        = 4096
	recordsPerChunk = chunkBytes / (headerBytes + maxQuery + maxReply)
)

type chunkSource func(visit func([]byte) error) error

func directorySource(path string, limit int) chunkSource {
	return func(visit func([]byte) error) error {
		root, err := os.OpenRoot(path)
		if err != nil {
			return err
		}
		defer root.Close()
		dir, err := root.Open(".")
		if err != nil {
			return err
		}
		defer dir.Close()
		// Count without retaining the listing. Opening all expected names below
		// also detects gaps, extra names and noncanonical numbering.
		files := 0
		for {
			entries, err := dir.ReadDir(128)
			for _, entry := range entries {
				if !entry.Type().IsRegular() {
					return errors.New("unexpected non-regular directory entry")
				}
			}
			files += len(entries)
			if files > limit {
				return errors.New("chunk count exceeds interval bound")
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
		buf := make([]byte, chunkBytes+1)
		for i := range files {
			f, err := root.OpenFile(fmt.Sprintf("%04d.bin", i), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			n, err := readChunk(f, buf)
			closeErr := f.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
			if err := visit(buf[:n]); err != nil {
				return err
			}
		}
		return nil
	}
}

func readChunk(f *os.File, buf []byte) (int, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > chunkBytes {
		return 0, errors.New("expected a nonempty regular bounded chunk")
	}
	n, err := io.ReadFull(f, buf)
	if err != io.ErrUnexpectedEOF || int64(n) != info.Size() {
		return 0, fmt.Errorf("invalid chunk read (%d bytes, %v)", n, err)
	}
	return n, nil
}

func decode(data []byte) (record, int, error) {
	if len(data) < headerBytes {
		return record{}, 0, errors.New("partial record header")
	}
	be := binary.BigEndian
	r := record{slot: be.Uint32(data), sent: be.Uint32(data[4:]), ended: be.Uint32(data[8:]), status: data[12]}
	q, a := int(be.Uint16(data[13:])), int(be.Uint16(data[15:]))
	size := headerBytes + q + a
	if q > maxQuery || a > maxReply || size > len(data) || r.ended > deadlineUS {
		return r, 0, errors.New("invalid capture size or terminal offset")
	}
	if r.status == unsent {
		if r.sent != math.MaxUint32 || q != 0 || a != 0 {
			return r, 0, errors.New("invalid unsent record")
		}
	} else {
		if q == 0 || r.sent > r.ended {
			return r, 0, errors.New("invalid attempted record")
		}
		switch r.status {
		case okReply, wrong:
			if a == 0 {
				return r, 0, errors.New("missing reply bytes")
			}
		case timedOut:
			if a != 0 || r.ended != deadlineUS {
				return r, 0, errors.New("invalid timeout")
			}
		default:
			return r, 0, errors.New("unknown outcome")
		}
	}
	return r, size, nil
}

type intervalReport struct {
	ManifestDigest           string           `json:"capture_manifest_sha256,omitempty"`
	SignedDenials            *uint32          `json:"signed_nxdomain_replies_verified,omitempty"`
	PositiveSignatures       *positiveReceipt `json:"positive_signatures,omitempty"`
	Kind                     string           `json:"kind"`
	Interval                 string           `json:"interval"`
	First                    uint32           `json:"first_slot"`
	End                      uint32           `json:"end_slot_exclusive"`
	Groups                   groups           `json:"groups"`
	Chunks                   int              `json:"chunks,omitempty"`
	Bytes                    uint64           `json:"capture_bytes,omitempty"`
	SuccessfulRepliesChecked *uint32          `json:"successful_replies_checked,omitempty"`
	QueryCheck               *questionReceipt `json:"query_check,omitempty"`
	Digest                   string           `json:"capture_sha256,omitempty"`
}

type intervalSpec struct {
	name  string
	slots uint32
}

func (s intervalSpec) maxChunks() int {
	return int((s.slots + recordsPerChunk - 1) / recordsPerChunk)
}

func analyze(m *metrics, s intervalSpec, source chunkSource, questions *questionSchedule, manifest *captureManifest, emit func(any) error) (groups, error) {
	m.reset()
	var ring [window]record
	var occupied [window]bool
	var next, first, checked, checkedReplies uint32
	var positives, rrsets, denials uint32
	var total uint64
	chunks := 0
	digest := sha256.New()
	err := source(func(data []byte) error {
		chunks++
		if chunks > s.maxChunks() || len(data) == 0 || len(data) > chunkBytes {
			return errors.New("chunk bound exceeded")
		}
		total += uint64(len(data))
		digest.Write(data)
		for len(data) > 0 {
			r, size, err := decode(data)
			if err != nil {
				return fmt.Errorf("chunk %d: %w", chunks-1, err)
			}
			index := r.slot % window
			if r.slot < next || r.slot >= s.slots || r.slot-next >= window || occupied[index] {
				return fmt.Errorf("duplicate, out-of-range or excessively reordered slot %d (next %d)", r.slot, next)
			}
			if questions != nil && r.status != unsent {
				end := headerBytes + int(binary.BigEndian.Uint16(data[13:]))
				if err := questions.check(r.slot, data[headerBytes:end]); err != nil {
					return fmt.Errorf("slot %d: %w", r.slot, err)
				}
				if questions.checkReplies && r.status == okReply {
					if err := questions.checkReply(r.slot, data[headerBytes:end], data[end:size]); err != nil {
						return fmt.Errorf("slot %d reply: %w", r.slot, err)
					}
					checkedReplies++
					if questions.trust != nil {
						row := questions.row(r.slot)
						if questions.verifyDenials && row.authenticated && row.negative {
							denials++
						}
						if row.authenticated && !row.negative {
							positives++
							rrsets++
							if row.alias != "" {
								rrsets++
							}
						}
					}
				}
				checked++
			}
			data = data[size:]
			ring[index], occupied[index] = r, true
			for occupied[next%window] {
				m.add(ring[next%window])
				occupied[next%window] = false
				next++
				if next%minuteSlots == 0 || next == s.slots {
					if err := emit(intervalReport{Kind: "minute", Interval: s.name, First: first, End: next, Groups: m.finishMinute()}); err != nil {
						return err
					}
					first = next
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if next != s.slots {
		return nil, fmt.Errorf("incomplete interval, first missing slot %d", next)
	}
	actualDigest := hex.EncodeToString(digest.Sum(nil))
	if manifest != nil && manifest.byRole[s.name] != actualDigest {
		return nil, fmt.Errorf("capture SHA-256 mismatch for %s: got %s, expected %s", s.name, actualDigest, manifest.byRole[s.name])
	}
	result := m.finishInterval()
	report := intervalReport{Kind: "interval_complete", Interval: s.name, End: next, Groups: result, Chunks: chunks, Bytes: total, Digest: actualDigest}
	if manifest != nil {
		report.ManifestDigest = manifest.digest
	}
	if questions != nil {
		if p := questions.trust; p != nil {
			report.PositiveSignatures = &positiveReceipt{p.digest, p.start, p.end, positives, rrsets}
		}
		if questions.verifyDenials {
			report.SignedDenials = &denials
		}
		report.QueryCheck = &questionReceipt{Corpus: corpusDigest, Checked: checked}
		if questions.checkReplies {
			report.SuccessfulRepliesChecked = &checkedReplies
		}
	}
	return result, emit(report)
}
