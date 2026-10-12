// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"math"
	"strings"
)

const metadataABIFactCount = 68
const metadataABILineBytes = 128
const metadataABIBatchBytes = 8192

// Research policy ceiling, not an installed struct-size claim.
const metadataABIStructBytes = 65536

type metadataABIFacts [metadataABIFactCount]uint32

func metadataABIKeys() [metadataABIFactCount]string {
	return [metadataABIFactCount]string{
		"CHAR_BITS",
		"INT_BITS",
		"PID_T_BITS",
		"PID_T_SIGNED",
		"UID_T_BITS",
		"UID_T_SIGNED",
		"GID_T_BITS",
		"GID_T_SIGNED",
		"CTL_KERN",
		"KERN_PROC",
		"KERN_PROC_PID",
		"KINFO_BYTES",
		"GROUP_CAPACITY",
		"GROUP_STRIDE",
		"PID_OFFSET",
		"PID_BYTES",
		"PID_SIGNED",
		"PPID_OFFSET",
		"PPID_BYTES",
		"PPID_SIGNED",
		"PGID_OFFSET",
		"PGID_BYTES",
		"PGID_SIGNED",
		"SID_OFFSET",
		"SID_BYTES",
		"SID_SIGNED",
		"RUID_OFFSET",
		"RUID_BYTES",
		"RUID_SIGNED",
		"EUID_OFFSET",
		"EUID_BYTES",
		"EUID_SIGNED",
		"SUID_OFFSET",
		"SUID_BYTES",
		"SUID_SIGNED",
		"RGID_OFFSET",
		"RGID_BYTES",
		"RGID_SIGNED",
		"EGID_OFFSET",
		"EGID_BYTES",
		"EGID_SIGNED",
		"SGID_OFFSET",
		"SGID_BYTES",
		"SGID_SIGNED",
		"NGROUPS_OFFSET",
		"NGROUPS_BYTES",
		"NGROUPS_SIGNED",
		"GROUPS_OFFSET",
		"GROUPS_BYTES",
		"GROUPS_SIGNED",
		"THREAD_FLAGS_OFFSET",
		"THREAD_FLAGS_BYTES",
		"THREAD_FLAGS_SIGNED",
		"PROCESS_FLAGS_OFFSET",
		"PROCESS_FLAGS_BYTES",
		"PROCESS_FLAGS_SIGNED",
		"EXTRA_FLAGS_OFFSET",
		"EXTRA_FLAGS_BYTES",
		"EXTRA_FLAGS_SIGNED",
		"TRACE_FLAGS_OFFSET",
		"TRACE_FLAGS_BYTES",
		"TRACE_FLAGS_SIGNED",
		"PLEDGE_BITS_OFFSET",
		"PLEDGE_BITS_BYTES",
		"PLEDGE_BITS_SIGNED",
		"STATE_OFFSET",
		"STATE_BYTES",
		"STATE_SIGNED",
	}
}

// Syntax only. Wrong/unusable layouts remain diagnostic facts, never native ABI.
type metadataABIRecord struct {
	Facts    metadataABIFacts
	Record   string
	original string
	parsed   bool
}

func parseMetadataABI(data []byte) (metadataABIRecord, error) {
	var zero metadataABIRecord
	if len(data) == 0 || len(data) > metadataABIBatchBytes || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != metadataABIFactCount {
		return zero, errors.New("incomplete or oversized metadata ABI batch")
	}
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return zero, errors.New("non-ASCII metadata ABI batch")
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	keys := metadataABIKeys()
	out := metadataABIRecord{Record: string(data), original: string(data)}
	for i, line := range lines {
		if len(line)+1 > metadataABILineBytes {
			return zero, errors.New("oversized metadata ABI line")
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] != "NV_STOP_META_ABI" || f[1] != "1" || f[2] != keys[i] {
			return zero, errors.New("metadata ABI tag/version/key/order mismatch")
		}
		n, e := stopDecimal(f[3])
		if e != nil || n > math.MaxUint32 {
			return zero, errors.New("invalid metadata ABI fact")
		}
		out.Facts[i] = uint32(n)
	}
	out.parsed = true
	return out, nil
}

// Supported shape only; field meaning and installed source/header/compiler/
// artifact/kernel authentication remain independent native gates.
func validMetadataABIFacts(f metadataABIFacts) bool {
	expectedTypes := [8]uint32{8, 32, 32, 1, 32, 0, 32, 0}
	for i, n := range expectedTypes {
		if f[i] != n {
			return false
		}
	}
	for _, n := range f[8:11] {
		if n == 0 || n > math.MaxInt32 {
			return false
		}
	}
	if f[11] == 0 || f[11] > metadataABIStructBytes || f[12] == 0 || f[12] > stopMetadataMaxGroups || f[13] != 4 {
		return false
	}
	// Scalar bytes and signedness in the contract's fixed selected-field order.
	widths := [18]uint32{4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 2, 0, 4, 4, 4, 4, 8, 1}
	signs := [18]uint32{1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1}
	widths[11] = f[12] * f[13]
	for i, width := range widths {
		j := 14 + 3*i
		offset, size := uint64(f[j]), uint64(f[j+1])
		if f[j+1] != width || f[j+2] != signs[i] || offset+size > uint64(f[11]) {
			return false
		}
		for k := 0; k < i; k++ {
			p := 14 + 3*k
			previous, end := uint64(f[p]), uint64(f[p])+uint64(f[p+1])
			if offset < end && previous < offset+size {
				return false
			}
		}
	}
	return true
}

// Every expected fact must come from separately trusted reviewed inputs. Passing
// this check never authenticates those inputs, the emitted batch or native ABI.
func checkMetadataABI(out metadataABIRecord, expected metadataABIFacts) error {
	if !out.parsed || out.Record != out.original || !validMetadataABIFacts(expected) {
		return errors.New("metadata ABI unparsed/replaced or expected profile unsupported")
	}
	actual, e := parseMetadataABI([]byte(out.Record))
	if e != nil {
		return e
	}
	if out.Facts != actual.Facts {
		return errors.New("metadata ABI facts differ from retained original")
	}
	if actual.Facts != expected {
		return errors.New("metadata ABI differs from independent expected facts")
	}
	return nil
}
