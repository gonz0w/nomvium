// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// Independent packed vector: LE boundary values, DNS ID zero, FD zero and the
// largest wire length/attempt. It is a shape test, not a native trace receipt.
const boundaryVector = "4e5655500108000008070605040302010102030405060708ffffffffffffffff0200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000ffff0100000000000000ffffffff0400000000000000000000000000000000000000"

func encode(r Record) []byte {
	data := make([]byte, RecordSize)
	copy(data, "NVUP")
	data[4], data[5], data[6], data[7] = 1, byte(r.Event), byte(r.Role), byte(r.Reason)
	le := binary.LittleEndian
	for i, v := range []uint64{r.Sequence, r.MonotonicNS, r.Service, r.Pending, r.Timer, r.Arm, r.Callback, r.Parent, r.Receive, r.Socket} {
		le.PutUint64(data[8+8*i:16+8*i], v)
	}
	le.PutUint32(data[88:92], uint32(r.FD))
	le.PutUint16(data[92:94], r.DNSID)
	le.PutUint16(data[94:96], r.WireLength)
	le.PutUint32(data[96:100], uint32(r.Result))
	le.PutUint32(data[100:104], r.TimeoutMS)
	le.PutUint32(data[104:108], r.Attempt)
	le.PutUint32(data[108:112], r.Case)
	return data
}
func encodeAll(records []Record) []byte {
	var data []byte
	for _, r := range records {
		data = append(data, encode(r)...)
	}
	return data
}
func decodeAll(data []byte) ([]Record, error) {
	records := make([]Record, 0, len(data)/RecordSize)
	for i := 0; i < len(data); i += RecordSize {
		r, err := Decode(data[i : i+RecordSize])
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, nil
}
func TestIndependentEncodingBoundaryVector(t *testing.T) {
	data, err := hex.DecodeString(boundaryVector)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	want := Record{Event: SendReturn, Sequence: 0x0102030405060708, MonotonicNS: 0x0807060504030201, Service: ^uint64(0), Pending: 2, Socket: 3, FD: 0, WireLength: 65535, Result: 1, Attempt: ^uint32(0), Case: 4}
	if r != want || !bytes.Equal(encode(r), data) {
		t.Fatalf("%+v", r)
	}
}
func TestAllFixtureRecordsDecodeExactly(t *testing.T) {
	for _, records := range [][]Record{positive(1, false, false), positive(3, false, true), positive(4, true, false), silent()} {
		for _, want := range records {
			r, err := Decode(encode(want))
			if err != nil || r != want {
				t.Fatalf("want=%+v got=%+v err=%v", want, r, err)
			}
		}
	}
}
func TestMalformedPayloadsNeverReturnPartialValues(t *testing.T) {
	base, _ := hex.DecodeString(boundaryVector)
	for n := 0; n < RecordSize; n++ {
		if r, err := Decode(base[:n]); err == nil || r != (Record{}) {
			t.Fatalf("prefix %d %+v %v", n, r, err)
		}
	}
	cases := [][]byte{append(append([]byte(nil), base...), 0)}
	for _, offset := range []int{0, 4, 5, 6, 7, 108, 112, 113, 127} {
		data := append([]byte(nil), base...)
		data[offset] = 255
		cases = append(cases, data)
	}
	endian := append([]byte(nil), base...)
	binary.BigEndian.PutUint32(endian[108:112], 4)
	cases = append(cases, endian)
	for _, data := range cases {
		if r, err := Decode(data); err == nil || r != (Record{}) {
			t.Fatalf("malformed payload passed: %+v %v", r, err)
		}
	}
}
func TestEventFieldContracts(t *testing.T) {
	base := positive(1, false, false)
	for _, r := range base {
		bad := r
		bad.Case = 0
		if _, err := Decode(encode(bad)); err == nil {
			t.Fatal("missing case passed")
		}
		bad = r
		bad.Sequence = 0
		if _, err := Decode(encode(bad)); err == nil {
			t.Fatal("missing sequence passed")
		}
		bad = r
		bad.FD = -2
		if _, err := Decode(encode(bad)); err == nil {
			t.Fatal("negative FD passed")
		}
	}
	for _, tc := range []struct {
		event Event
		fn    func(*Record)
	}{
		{ServiceCreate, func(r *Record) { r.Pending = 2; r.Attempt = 1 }},
		{PendingCreate, func(r *Record) { r.Attempt = 0 }},
		{SocketBind, func(r *Record) { r.FD = -1 }},
		{SendReturn, func(r *Record) { r.Result = -1 }},
		{SendEnter, func(r *Record) { r.WireLength = 11 }},
		{ReplyLookup, func(r *Record) { r.Receive = 0 }},
		{TimerCreate, func(r *Record) { r.Arm = 1 }},
		{ArmEnter, func(r *Record) { r.TimeoutMS = 60001 }},
		{CancelReturn, func(r *Record) { r.Reason = Retry }},
		{DispatchEnter, func(r *Record) { r.Result = 32 }},
		{CallbackEnter, func(r *Record) { r.Reason = BadHeader }},
		{WorkerOutcome, func(r *Record) { r.Reason = BadHeader; r.Result = -1 }},
	} {
		records := change(base, tc.event, 0, tc.fn)
		for i := range records {
			if records[i] != base[i] {
				if _, err := Decode(encode(records[i])); err == nil {
					t.Fatalf("forged shape passed %+v", records[i])
				}
				break
			}
		}
	}
}
func TestAdditionalDeclaredReasonsAndSignedResults(t *testing.T) {
	for _, r := range []Record{
		{Event: ReplyLookup, Reason: ReceiveError, Receive: 1, Socket: 2, FD: 3, Result: -1},
		{Event: ReplyLookup, Reason: ShortPacket, Receive: 1, Socket: 2, FD: 3},
		{Event: ReplyLookup, Reason: ShortPacket, Receive: 1, Socket: 2, FD: 3, WireLength: 11},
		{Event: ServiceAction, Service: 1, FD: -1, Reason: Retry, Result: 1},
		{Event: ServiceAction, Service: 1, FD: -1, Reason: EDNSFallback, Result: 5},
		{Event: ServiceAction, Service: 1, FD: -1, Reason: TCPFallback, Result: 3},
		{Event: DispatchEnter, Role: InitialSend, Reason: NotTimeout, Service: 1, Timer: 2, Arm: 1, Callback: 3, FD: -1, Result: 2},
	} {
		r.Sequence, r.Case = 1, 1
		got, err := Decode(encode(r))
		if err != nil || got != r {
			t.Fatalf("%+v %+v %v", r, got, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	boundary, _ := hex.DecodeString(boundaryVector)
	f.Add(boundary)
	f.Add([]byte{})
	for _, r := range silent() {
		f.Add(encode(r))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Decode(data)
		if err != nil {
			if r != (Record{}) {
				t.Fatal("partial value on rejection")
			}
			return
		}
		if len(data) != RecordSize || !bytes.Equal(encode(r), data) {
			t.Fatal("accepted noncanonical payload")
		}
	})
}
func FuzzLifetimes(f *testing.F) {
	for _, records := range [][]Record{positive(1, false, false), positive(3, false, true), positive(4, true, false), silent()} {
		f.Add(encodeAll(records))
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || len(data) > 128*RecordSize || len(data)%RecordSize != 0 {
			return
		}
		r, err := decodeAll(data)
		if err != nil {
			return
		}
		c, err := CheckRecords(r, summary(r))
		if err != nil {
			if c != (Counts{}) {
				t.Fatal("partial passing counts on rejection")
			}
			return
		}
		if c.Records != uint64(len(r)) {
			t.Fatal("accepted missing records")
		}
		// Complete metadata and record streams are deterministic and immutable.
		again, err := CheckRecords(r, summary(r))
		if err != nil || again != c || !bytes.Equal(data, encodeAll(r)) {
			t.Fatal("state leaked between analyses")
		}
		bad := summary(r)
		bad.SuccessfulEmissions++
		if _, err := CheckRecords(r, bad); err == nil {
			t.Fatal("accepted missing emission")
		}
	})
}
