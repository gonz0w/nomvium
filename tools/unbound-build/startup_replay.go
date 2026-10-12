// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

type traceReplay struct {
	PID, TID         int
	Mode             udpprobe.Mode
	Calls, WriteCall int
}

// Pure consistency replay of original bytes. Native provenance, snapshots,
// matched builds and teardown are independently admitted by the host analyzer.
func replayStartupTraces(r startupReceipt) ([]traceReplay, error) {
	if len(r.Traces) != 2 || len(r.Arms) != 10 {
		return nil, errors.New("missing traced arms")
	}
	var out []traceReplay
	for i, tr := range r.Traces {
		arm := r.Arms[8+i]
		if !tr.Passed || !tr.Cleared || !tr.Attempted || tr.Error != "" || tr.PID != arm.PID || tr.Mode != udpprobe.Mode(i+1) || len(tr.Raw) == 0 || len(tr.Raw) >= traceRawCap || len(tr.RawAfter) != 0 || len(tr.Decoded) == 0 || len(tr.Decoded) >= traceTextCap {
			return nil, errors.New("failed or bounded trace replay")
		}
		raw, decoded, log := sha256.Sum256(tr.Raw), sha256.Sum256(tr.Decoded), sha256.Sum256(arm.Stderr)
		if tr.RawSHA256 != hex.EncodeToString(raw[:]) || tr.DecodedSHA256 != hex.EncodeToString(decoded[:]) || tr.StderrSHA256 != hex.EncodeToString(log[:]) {
			return nil, errors.New("trace replay digests")
		}
		joined, e := udpprobe.CheckControlTrace(tr.Decoded, arm.Stderr, udpprobe.ControlTraceScope{PID: uint32(tr.PID), TID: uint32(tr.TID), Mode: tr.Mode, DecodedSHA256: decoded, StderrSHA256: log})
		if e != nil {
			return nil, e
		}
		if e := traceStderrLifetime(joined.Envelope.Calls); e != nil {
			return nil, e
		}
		out = append(out, traceReplay{tr.PID, tr.TID, tr.Mode, len(joined.Envelope.Calls), joined.WriteCall})
	}
	return out, nil
}

func startupReplayMain() error {
	data, e := io.ReadAll(io.LimitReader(os.Stdin, 120<<20))
	if e != nil || len(data) >= 120<<20 {
		return errors.New("trace receipt transport bound")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var r startupReceipt
	if e := d.Decode(&r); e != nil {
		return e
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return errors.New("trailing trace receipt")
	}
	replay, e := replayStartupTraces(r)
	if e != nil {
		return fmt.Errorf("trace consistency replay: %w", e)
	}
	return json.NewEncoder(os.Stdout).Encode(replay)
}
