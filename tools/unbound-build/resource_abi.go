// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"math"
	"strings"
)

const resourceABIFactCount = 16
const resourceABILineBytes = 128
const resourceABIBatchBytes = 2048

// Research policy ceiling, not an installed struct-size claim.
const resourceABIStructBytes = 65536

type resourceABIFacts [resourceABIFactCount]uint64

func resourceABIKeys() [resourceABIFactCount]string {
	return [resourceABIFactCount]string{
		"CHAR_BITS",
		"INT_BITS",
		"INT_SIGNED",
		"RLIM_T_BITS",
		"RLIM_T_SIGNED",
		"RLIMIT_NOFILE",
		"RLIMIT_STRUCT_BYTES",
		"RLIM_INFINITY",
		"RLIM_SAVED_CUR",
		"RLIM_SAVED_MAX",
		"CUR_OFFSET",
		"CUR_BYTES",
		"CUR_SIGNED",
		"MAX_OFFSET",
		"MAX_BYTES",
		"MAX_SIGNED",
	}
}

// Syntax only. Wrong/unusable layouts remain diagnostic facts, never native ABI.
type resourceABIRecord struct {
	Facts    resourceABIFacts
	Record   string
	original string
	parsed   bool
}

func parseResourceABI(data []byte) (resourceABIRecord, error) {
	var zero resourceABIRecord
	if len(data) == 0 || len(data) > resourceABIBatchBytes || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != resourceABIFactCount {
		return zero, errors.New("incomplete or oversized resource ABI batch")
	}
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return zero, errors.New("non-ASCII resource ABI batch")
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	keys := resourceABIKeys()
	out := resourceABIRecord{Record: string(data), original: string(data)}
	for i, line := range lines {
		if len(line)+1 > resourceABILineBytes {
			return zero, errors.New("oversized resource ABI line")
		}
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] != "NV_STOP_RESOURCE_ABI" || f[1] != "1" || f[2] != keys[i] {
			return zero, errors.New("resource ABI tag/version/key/order mismatch")
		}
		n, e := stopDecimal(f[3])
		if e != nil {
			return zero, errors.New("invalid resource ABI fact")
		}
		out.Facts[i] = n
	}
	out.parsed = true
	return out, nil
}

// Supported shape only; field meaning and installed source/header/compiler/
// artifact/kernel authentication remain independent native gates.
func validResourceABIFacts(f resourceABIFacts) bool {
	for i, n := range [5]uint64{8, 32, 1, 64, 0} {
		if f[i] != n {
			return false
		}
	}
	if f[5] > math.MaxInt32 || f[6] == 0 || f[6] > resourceABIStructBytes {
		return false
	}
	// Aliases are allowed. No guessed maximum, required equality or uniqueness.
	for _, sentinel := range f[7:10] {
		if sentinel == 0 {
			return false
		}
	}
	for i := 0; i < 2; i++ {
		j := 10 + 3*i
		offset, size := f[j], f[j+1]
		// Inputs are full uint64: check subtraction before adding intervals.
		if size != 8 || f[j+2] != 0 || offset > f[6] || size > f[6]-offset {
			return false
		}
		for k := 0; k < i; k++ {
			p := 10 + 3*k
			previous, end := f[p], f[p]+f[p+1]
			if offset < end && previous < offset+size {
				return false
			}
		}
	}
	return true
}

// Every expected fact must come from separately trusted reviewed inputs. Passing
// this check never authenticates those inputs, the emitted batch or native ABI.
func checkResourceABI(out resourceABIRecord, expected resourceABIFacts) error {
	if !out.parsed || out.Record != out.original || !validResourceABIFacts(expected) {
		return errors.New("resource ABI unparsed/replaced or expected profile unsupported")
	}
	actual, e := parseResourceABI([]byte(out.Record))
	if e != nil {
		return e
	}
	if out.Facts != actual.Facts {
		return errors.New("resource ABI facts differ from retained original")
	}
	if actual.Facts != expected {
		return errors.New("resource ABI differs from independent expected facts")
	}
	return nil
}
