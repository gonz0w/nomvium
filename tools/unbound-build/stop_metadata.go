// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
)

const stopMetadataMaxBytes = 4096
const stopMetadataMaxGroups = 128 // Reader policy, never an installed KI_NGROUPS fact.

// Trusted internal facts for a future authenticated native reader. Synthetic
// facts in tests do not establish installed widths, capacity or kernel layout.
type stopMetadataABI struct {
	IDBits, FlagBits, PledgeBits, StateBits, GroupCapacity int
}

func (a stopMetadataABI) valid() bool {
	return a.IDBits == 32 && a.FlagBits == 32 && a.PledgeBits == 64 && a.StateBits == 8 && a.GroupCapacity > 0 && a.GroupCapacity <= stopMetadataMaxGroups
}

type stopMetadataIdentity struct {
	Parent, Group, Session int
	UIDs, GIDs             [3]uint32 // Real, effective, saved; never filled from a banner/default.
}
type stopMetadataFlags struct {
	Thread, Process, Extra, Trace uint32
	Pledge                        uint64
	State                         uint8
}
type stopMetadataValues struct {
	Identity   stopMetadataIdentity
	GroupCount uint32
	Groups     []uint32 // Order and duplicates are diagnostic facts, not normalized.
	Flags      stopMetadataFlags
}
type stopMetadataRecord struct {
	PID, Return int
	Errno       uint32
	Values      *stopMetadataValues // nil for failed reads, never substituted zero metadata.
	Record      string              // Complete original line including LF.
	original    string
	abi         stopMetadataABI
	parsed      bool
}

// Syntax only. No live process, sysctl, ABI/helper ownership or native admission.
func parseStopMetadata(data []byte, pid int, abi stopMetadataABI) (stopMetadataRecord, error) {
	var zero stopMetadataRecord
	if pid < 1 || pid > math.MaxInt32 || !abi.valid() {
		return zero, errors.New("invalid expected metadata identity/ABI")
	}
	if len(data) == 0 || len(data) > stopMetadataMaxBytes || data[len(data)-1] != '\n' || bytes.Count(data, []byte{'\n'}) != 1 {
		return zero, errors.New("incomplete or oversized metadata record")
	}
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 32 || b > 126) {
			return zero, errors.New("non-ASCII metadata record")
		}
	}
	f := strings.Split(string(data[:len(data)-1]), "\t")
	if len(f) != 22 || f[0] != "NV_STOP_META" || f[1] != "1" || f[4] != strconv.Itoa(pid) {
		return zero, errors.New("metadata version/identity/shape mismatch")
	}
	errno, e := stopDecimal(f[3])
	if e != nil || errno > math.MaxInt32 {
		return zero, errors.New("invalid metadata errno")
	}
	out := stopMetadataRecord{PID: pid, Errno: uint32(errno), Record: string(data), original: string(data), abi: abi}
	switch f[2] {
	case "-1":
		if errno == 0 {
			return zero, errors.New("failed metadata read lacks errno")
		}
		for _, s := range f[5:] {
			if s != "-" {
				return zero, errors.New("failed metadata read has values")
			}
		}
		out.Return = -1
	case "0":
		if errno != 0 {
			return zero, errors.New("successful metadata read has errno")
		}
		// Every scalar is independently canonical and bounded before conversion.
		var nums [22]uint64
		for i := 5; i < len(f); i++ {
			// Explicit group list is parsed after its bounded count.
			if i == 15 {
				continue
			}
			n, err := stopDecimal(f[i])
			if err != nil {
				return zero, errors.New("invalid metadata decimal")
			}
			bound := uint64(math.MaxUint32)
			switch {
			case i <= 7:
				bound = math.MaxInt32
			case i == 14:
				bound = uint64(abi.GroupCapacity)
			case i == 20:
				bound = math.MaxUint64
			case i == 21:
				bound = math.MaxUint8
			}
			if n > bound || i <= 7 && n == 0 {
				return zero, errors.New("metadata scalar outside admitted width/capacity")
			}
			nums[i] = n
		}
		v := &stopMetadataValues{
			Identity: stopMetadataIdentity{
				Parent: int(nums[5]), Group: int(nums[6]), Session: int(nums[7]),
				UIDs: [3]uint32{uint32(nums[8]), uint32(nums[9]), uint32(nums[10])},
				GIDs: [3]uint32{uint32(nums[11]), uint32(nums[12]), uint32(nums[13])},
			},
			GroupCount: uint32(nums[14]),
			Flags: stopMetadataFlags{
				Thread: uint32(nums[16]), Process: uint32(nums[17]),
				Extra: uint32(nums[18]), Trace: uint32(nums[19]),
				Pledge: nums[20], State: uint8(nums[21]),
			},
		}
		if v.GroupCount == 0 {
			if f[15] != "-" {
				return zero, errors.New("zero groups require explicit absent list")
			}
		} else {
			g := strings.Split(f[15], ",")
			if len(g) != int(v.GroupCount) {
				return zero, errors.New("metadata group count/list disagreement")
			}
			v.Groups = make([]uint32, len(g))
			for i, s := range g {
				n, err := stopDecimal(s)
				if err != nil || n > math.MaxUint32 {
					return zero, errors.New("invalid metadata group ID")
				}
				v.Groups[i] = uint32(n)
			}
		}
		out.Values = v
	default:
		return zero, errors.New("unexpected metadata read return")
	}
	out.parsed = true
	return out, nil
}

type stopMetadataMask struct{ Required, Allowed uint32 }

func (m stopMetadataMask) valid() bool { return m.Required & ^m.Allowed == 0 }
func (m stopMetadataMask) matches(n uint32) bool {
	return n&m.Required == m.Required && n & ^m.Allowed == 0
}

// These expectations need separate installed/native authentication. Allowing a
// bit does not explain it or authenticate this profile; a constructor must do so.
type stopMetadataProfile struct {
	ABI                    stopMetadataABI
	PID, Parent            int
	UID, GID               uint32
	Thread, Process, Extra stopMetadataMask
	Trace                  uint32
	Pledge                 uint64
	State                  uint8
}

func (p stopMetadataProfile) valid() bool {
	return p.ABI.valid() && p.PID > 0 && p.PID <= math.MaxInt32 && p.Parent > 0 && p.Parent <= math.MaxInt32 && p.Parent != p.PID && p.UID != 0 && p.GID != 0 && p.Thread.valid() && p.Process.valid() && p.Extra.valid() && p.Process.Required != 0 && p.Extra.Required != 0 && p.Pledge != 0 && p.State != 0
}
func sameStopMetadata(a, b *stopMetadataValues) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Identity == b.Identity && a.GroupCount == b.GroupCount && slices.Equal(a.Groups, b.Groups) && a.Flags == b.Flags
}

// Separate value/profile check, never native acceptance. Retained originals and
// initial ABI facts prevent coordinated decoded-field/record/ABI substitution.
func checkStopMetadata(out stopMetadataRecord, p stopMetadataProfile) error {
	if !p.valid() || !out.parsed || out.abi != p.ABI || out.PID != p.PID || out.Record != out.original {
		return errors.New("metadata was not parsed with these identity/ABI facts")
	}
	actual, e := parseStopMetadata([]byte(out.Record), p.PID, p.ABI)
	if e != nil {
		return e
	}
	if out.Return != actual.Return || out.Errno != actual.Errno || !sameStopMetadata(out.Values, actual.Values) {
		return errors.New("parsed metadata differs from original record")
	}
	if actual.Return != 0 {
		return errors.New("native metadata read reported failure")
	}
	v := actual.Values
	i := v.Identity
	f := v.Flags
	if i.Parent != p.Parent || i.Group != p.PID || i.Session != p.PID || i.UIDs != [3]uint32{p.UID, p.UID, p.UID} || i.GIDs != [3]uint32{p.GID, p.GID, p.GID} || v.GroupCount != 0 || len(v.Groups) != 0 {
		return errors.New("metadata stopped identity/groups mismatch")
	}
	if !p.Thread.matches(f.Thread) || !p.Process.matches(f.Process) || !p.Extra.matches(f.Extra) || f.Trace != p.Trace || f.Pledge != p.Pledge || f.State != p.State {
		return errors.New("metadata stopped state/flags mismatch")
	}
	return nil
}
