// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

const bootstrapCapsuleMax = 4096

// A capsule transports already admitted facts; parsing creates no authority,
// reservation, clock qualification or permission to observe its target.
// The Go COMMAND handoff supplies checked held FD11/12 transport. Native entry
// stays unwired until genuine installed-input, profile, owner and permit producers
// are connected.
type bootstrapCapsule struct {
	Role                                              string
	Job, Ordinal, Parent, Target                      int
	ChildEUID                                         *uint32
	Phase                                             string
	ExecEnd, StageEnd                                 uint64 // Zero is absent, exclusively for initial inert ABI.
	Image, Source, Vector, Inputs, Namespace, ABI, VM [32]byte
}

var bootstrapCapsuleKeys = [...]string{"role", "job", "ordinal", "parent", "target", "child-euid", "phase", "exec-end-ns", "stage-end-ns", "image", "source", "vector", "inputs", "namespace", "abi", "vm"}

func (c bootstrapCapsule) valid() bool {
	zero := [32]byte{}
	if c.Ordinal < 1 || c.Ordinal > 32 || c.Parent < 2 || c.Parent > math.MaxInt32 || c.Job < 0 || c.Job > 12 ||
		c.Image == zero || c.Source == zero || c.Inputs == zero || c.Namespace == zero || c.VM == zero ||
		c.Phase != "QUALIFICATION" && c.Phase != "REPLAY" && c.Phase != "ADMITTED" {
		return false
	}
	initial := c.Role == "ABI" && c.ABI == zero
	if initial {
		if c.Phase != "QUALIFICATION" || c.ExecEnd != 0 || c.StageEnd != 0 {
			return false
		}
	} else if c.ABI == zero || c.ExecEnd == 0 || c.StageEnd < c.ExecEnd {
		return false
	}
	switch c.Role {
	case "ABI":
		return c.Job == 0 && c.Target == 0 && c.ChildEUID == nil && c.Vector == zero
	case "PROFILE":
		return c.Job == 0 && c.Target > 1 && c.Target <= math.MaxInt32 && c.ChildEUID == nil && c.Vector == zero
	case "COMMAND":
		if c.Job < 1 || c.Target != 0 || c.ChildEUID == nil || c.Vector == zero {
			return false
		}
		// Parent/root credentials are deliberately not derived from this child field.
		if c.Job == 8 && *c.ChildEUID == 0 || c.Job != 8 && *c.ChildEUID != 0 {
			return false
		}
		if c.Job == 4 {
			return c.Phase == "REPLAY"
		}
		if c.Job == 12 {
			return c.Phase == "ADMITTED"
		}
		return c.Phase == "QUALIFICATION"
	}
	return false
}
func bootstrapOptionalUint(n uint64) string {
	if n == 0 {
		return "-"
	}
	return strconv.FormatUint(n, 10)
}
func bootstrapOptionalDigest(d [32]byte) string {
	if d == ([32]byte{}) {
		return "-"
	}
	return hex.EncodeToString(d[:])
}
func (c bootstrapCapsule) marshal() ([]byte, error) {
	if !c.valid() {
		return nil, errors.New("invalid bootstrap capsule")
	}
	uid := "-"
	if c.ChildEUID != nil {
		uid = strconv.FormatUint(uint64(*c.ChildEUID), 10)
	}
	values := []string{c.Role, strconv.Itoa(c.Job), strconv.Itoa(c.Ordinal), strconv.Itoa(c.Parent), bootstrapOptionalUint(uint64(c.Target)), uid, c.Phase, bootstrapOptionalUint(c.ExecEnd), bootstrapOptionalUint(c.StageEnd), bootstrapOptionalDigest(c.Image), bootstrapOptionalDigest(c.Source), bootstrapOptionalDigest(c.Vector), bootstrapOptionalDigest(c.Inputs), bootstrapOptionalDigest(c.Namespace), bootstrapOptionalDigest(c.ABI), bootstrapOptionalDigest(c.VM)}
	var b strings.Builder
	b.WriteString("NV_BOOT_CAPSULE\t1\n")
	for i, k := range bootstrapCapsuleKeys {
		fmt.Fprintf(&b, "%s\t%s\n", k, values[i])
	}
	return []byte(b.String()), nil
}
func parseBootstrapCapsule(data []byte) (bootstrapCapsule, error) {
	var c bootstrapCapsule
	fail := func() (bootstrapCapsule, error) {
		return bootstrapCapsule{}, errors.New("noncanonical bootstrap capsule")
	}
	if len(data) == 0 || len(data) > bootstrapCapsuleMax || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != 17 {
		return fail()
	}
	for _, b := range data {
		if b != '\t' && b != '\n' && (b < 32 || b > 126) {
			return fail()
		}
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	if lines[0] != "NV_BOOT_CAPSULE\t1" {
		return fail()
	}
	var v [16]string
	for i, k := range bootstrapCapsuleKeys {
		p := strings.Split(lines[i+1], "\t")
		if len(p) != 2 || p[0] != k {
			return fail()
		}
		v[i] = p[1]
	}
	c.Role, c.Phase = v[0], v[6]
	for _, f := range []struct {
		i, bits int
		dst     *int
	}{{1, 31, &c.Job}, {2, 31, &c.Ordinal}, {3, 31, &c.Parent}, {4, 31, &c.Target}} {
		if f.i == 4 && v[f.i] == "-" {
			continue
		}
		n, e := coUint(v[f.i], f.bits)
		if e != nil || f.i == 4 && n == 0 {
			return fail()
		}
		*f.dst = int(n)
	}
	if v[5] != "-" {
		n, e := coUint(v[5], 32)
		if e != nil {
			return fail()
		}
		u := uint32(n)
		c.ChildEUID = &u
	}
	for _, f := range []struct {
		i   int
		dst *uint64
	}{{7, &c.ExecEnd}, {8, &c.StageEnd}} {
		if v[f.i] == "-" {
			continue
		}
		n, e := coUint(v[f.i], 64)
		if e != nil || n == 0 {
			return fail()
		}
		*f.dst = n
	}
	for _, f := range []struct {
		i   int
		dst *[32]byte
	}{{9, &c.Image}, {10, &c.Source}, {11, &c.Vector}, {12, &c.Inputs}, {13, &c.Namespace}, {14, &c.ABI}, {15, &c.VM}} {
		if v[f.i] == "-" {
			continue
		}
		decoded, e := hex.DecodeString(v[f.i])
		if e != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != v[f.i] || bytes.Equal(decoded, make([]byte, 32)) {
			return fail()
		}
		copy(f.dst[:], decoded)
	}
	canonical, e := c.marshal()
	if e != nil || !bytes.Equal(canonical, data) {
		return fail()
	}
	return c, nil
}

// Closure rows describe independently authenticated files. This function supplies
// canonical composition only; computing a digest does not authenticate a file.
type bootstrapManifestRow struct {
	Name   string
	Bytes  uint64
	SHA256 [32]byte
}

func bootstrapManifestIdentity(rows []bootstrapManifestRow) ([32]byte, error) {
	data, err := bootstrapManifestData(rows)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(data), nil
}

func bootstrapManifestData(rows []bootstrapManifestRow) ([]byte, error) {
	if len(rows) == 0 || len(rows) > 20000 {
		return nil, errors.New("bootstrap manifest row bound")
	}
	sorted := slices.Clone(rows)
	slices.SortFunc(sorted, func(a, b bootstrapManifestRow) int { return strings.Compare(a.Name, b.Name) })
	var data []byte
	for i, row := range sorted {
		if len(row.Name) == 0 || len(row.Name) > 1024 || row.SHA256 == ([32]byte{}) || i > 0 && sorted[i-1].Name == row.Name {
			return nil, errors.New("bootstrap manifest identity")
		}
		for _, c := range []byte(row.Name) {
			if c < 33 || c > 126 || c == '\\' {
				return nil, errors.New("bootstrap manifest name")
			}
		}
		for _, p := range strings.Split(row.Name, "/") {
			if p == "" || p == "." || p == ".." {
				return nil, errors.New("bootstrap manifest route")
			}
		}
		data = fmt.Appendf(data, "%s\t%d\t%x\n", row.Name, row.Bytes, row.SHA256)
		if len(data) > 4<<20 {
			return nil, errors.New("bootstrap manifest byte bound")
		}
	}
	return data, nil
}

// Original inert clock observation, interpreted only after actual owned outer
// completion, source/image/ABI and held-output authentication by the native owner.
type bootstrapClockSample struct {
	PID, Clock, Result, Errno int
	Seconds, Nanoseconds, NS  uint64
}

func parseBootstrapClock(data []byte, actualPID, qualifiedClock int) (bootstrapClockSample, error) {
	var c bootstrapClockSample
	fail := func() (bootstrapClockSample, error) {
		return bootstrapClockSample{}, errors.New("invalid original bootstrap clock")
	}
	if actualPID < 2 || actualPID > math.MaxInt32 || qualifiedClock < 1 || qualifiedClock > math.MaxInt32 || len(data) == 0 || len(data) > 512 || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != 1 {
		return fail()
	}
	f := strings.Split(string(data[:len(data)-1]), "\t")
	if len(f) != 9 || f[0] != "NV_BOOT_CLOCK" || f[1] != "1" || f[2] != strconv.Itoa(actualPID) || f[3] != strconv.Itoa(qualifiedClock) {
		return fail()
	}
	ret, e1 := coInt(f[4], 32)
	en, e2 := coUint(f[5], 31)
	if e1 != nil || e2 != nil {
		return fail()
	}
	c.PID, c.Clock, c.Result, c.Errno = actualPID, qualifiedClock, int(ret), int(en)
	if ret != 0 {
		if ret != -1 || en == 0 || !coAbsent(f[6:]) {
			return fail()
		}
		return c, nil
	}
	if en != 0 {
		return fail()
	}
	var es [3]error
	c.Seconds, es[0] = coUint(f[6], 63)
	c.Nanoseconds, es[1] = coUint(f[7], 64)
	c.NS, es[2] = coUint(f[8], 64)
	if errors.Join(es[:]...) != nil || c.Nanoseconds >= 1000000000 || c.Seconds > (math.MaxUint64-c.Nanoseconds)/1000000000 || c.NS != c.Seconds*1000000000+c.Nanoseconds {
		return fail()
	}
	return c, nil
}

// This arithmetic cannot qualify clock domains/rates or the sample's provenance.
// The native controller must do that separately and retain this original bracket.
func bootstrapClockProjection(c bootstrapClockSample, before, after, deadline time.Time) (uint64, error) {
	if c.PID < 2 || c.PID > math.MaxInt32 || c.Clock < 1 || c.Clock > math.MaxInt32 || c.Result != 0 || c.Errno != 0 || c.Nanoseconds >= 1000000000 || c.Seconds > (math.MaxUint64-c.Nanoseconds)/1000000000 || c.NS != c.Seconds*1000000000+c.Nanoseconds || before.IsZero() || after.IsZero() || deadline.IsZero() || after.Before(before) || !deadline.After(after) {
		return 0, errors.New("unusable bootstrap clock bracket")
	}
	remaining := deadline.Sub(after)
	if remaining <= 0 || remaining > 40*time.Second || uint64(remaining) > math.MaxUint64-c.NS {
		return 0, errors.New("bootstrap clock projection overflow/bound")
	}
	return c.NS + uint64(remaining), nil
}
