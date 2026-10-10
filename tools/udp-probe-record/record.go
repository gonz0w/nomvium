// SPDX-License-Identifier: BSD-3-Clause
// Package udpprobe validates private research records and scoped kdump envelopes.
// It does not authenticate collector receipts, raw traces, shutdown summaries,
// packet provenance or resolver capability.
package udpprobe

import (
	"encoding/binary"
	"fmt"
)

const (
	RecordSize           = 128
	MaxRecords           = 32768
	MaxDepth             = 16
	netErrorMin    int32 = -5
	netTimeout     int32 = -2
	eventTimeout   int32 = 0x01
	knownEventBits int32 = 0x1f
)

type Event uint8

const (
	ServiceCreate Event = iota + 1
	ServiceEnd
	PendingCreate
	PendingEnd
	SocketBind
	SocketUnbind
	SendEnter
	SendReturn
	ReplyLookup
	TimerCreate
	TimerEnd
	ArmEnter
	ArmReturn
	CancelEnter
	CancelReturn
	DispatchEnter
	DispatchReturn
	CallbackEnter
	CallbackReturn
	WorkerOutcome
	ServiceAction
)

type Role uint8

const (
	NoTimer Role = iota
	InitialSend
	Response
	DelayClose
)

type Reason uint8

const (
	Ordinary Reason = iota
	Queued
	ReceiveError
	ShortPacket
	NoPending
	WrongPoint
	Accepted
	BadHeader
	Propagated
	Retry
	EDNSFallback
	TCPFallback
	NotTimeout
	InitialCallback
	ExpiryCallback
	DelayCallback
	ServicedCallback
	WorkerCallback
)

// Record is an explicitly decoded value, never a native C memory layout.
type Record struct {
	Event                             Event
	Role                              Role
	Reason                            Reason
	Sequence, MonotonicNS             uint64
	Service, Pending, Timer, Arm      uint64
	Callback, Parent, Receive, Socket uint64
	FD                                int32
	DNSID, WireLength                 uint16
	Result                            int32
	TimeoutMS, Attempt, Case          uint32
}

// Decode accepts exactly one canonical v1 payload; it never accepts a prefix.
func Decode(data []byte) (Record, error) {
	if len(data) != RecordSize || string(data[:4]) != "NVUP" || data[4] != 1 {
		return Record{}, fmt.Errorf("invalid record length, magic or version")
	}
	for _, b := range data[112:] {
		if b != 0 {
			return Record{}, fmt.Errorf("nonzero reserved byte")
		}
	}
	le := binary.LittleEndian
	r := Record{
		Event: Event(data[5]), Role: Role(data[6]), Reason: Reason(data[7]),
		Sequence: le.Uint64(data[8:16]), MonotonicNS: le.Uint64(data[16:24]),
		Service: le.Uint64(data[24:32]), Pending: le.Uint64(data[32:40]),
		Timer: le.Uint64(data[40:48]), Arm: le.Uint64(data[48:56]),
		Callback: le.Uint64(data[56:64]), Parent: le.Uint64(data[64:72]),
		Receive: le.Uint64(data[72:80]), Socket: le.Uint64(data[80:88]),
		FD: int32(le.Uint32(data[88:92])), DNSID: le.Uint16(data[92:94]),
		WireLength: le.Uint16(data[94:96]), Result: int32(le.Uint32(data[96:100])),
		TimeoutMS: le.Uint32(data[100:104]), Attempt: le.Uint32(data[104:108]),
		Case: le.Uint32(data[108:112]),
	}
	if err := r.validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

const (
	fService uint16 = 1 << iota
	fPending
	fTimer
	fArm
	fCallback
	fReceive
	fSocket
	fFD
	fWire
	fDuration
	fAttempt
)

func (r Record) fields() uint16 {
	var m uint16
	for i, v := range []uint64{r.Service, r.Pending, r.Timer, r.Arm, r.Callback, r.Receive, r.Socket} {
		if v != 0 {
			m |= 1 << i
		}
	}
	if r.FD != -1 {
		m |= fFD
	}
	if r.DNSID != 0 || r.WireLength != 0 {
		m |= fWire
	}
	if r.TimeoutMS != 0 {
		m |= fDuration
	}
	if r.Attempt != 0 {
		m |= fAttempt
	}
	return m
}

func (r Record) validate() error {
	if r.Sequence == 0 || r.Case < 1 || r.Case > 4 || r.FD < -1 {
		return fmt.Errorf("invalid sequence, case or descriptor")
	}
	var required, allowed uint16
	const pending = fService | fPending | fAttempt
	const wire = pending | fSocket | fFD | fWire
	const timer = fService | fTimer
	ordinary := func() bool { return r.Reason == Ordinary && r.Result == 0 }
	switch r.Event {
	case ServiceCreate, ServiceEnd:
		required, allowed = fService, fService
		if !ordinary() {
			return fmt.Errorf("invalid service boundary")
		}
	case PendingCreate, PendingEnd:
		required, allowed = pending, pending
		if r.Result != 0 || (r.Reason != Ordinary && !(r.Event == PendingCreate && r.Reason == Queued)) {
			return fmt.Errorf("invalid pending boundary")
		}
	case SocketBind, SocketUnbind:
		required, allowed = fSocket|fFD, fSocket|fFD
		if !ordinary() {
			return fmt.Errorf("invalid socket boundary")
		}
	case SendEnter, SendReturn:
		required, allowed = wire, wire
		if r.Reason != Ordinary || r.WireLength < 12 || r.Result < 0 || r.Result > 1 || (r.Event == SendEnter && r.Result != 0) {
			return fmt.Errorf("invalid send boundary")
		}
	case ReplyLookup:
		required = fReceive | fSocket | fFD
		allowed = required | fWire
		if r.Reason == Accepted || r.Reason == WrongPoint {
			required |= pending | fWire
			allowed |= pending
		}
		switch r.Reason {
		case ReceiveError:
			if (r.Result >= 0 || r.Result < netErrorMin) || r.WireLength != 0 || r.DNSID != 0 {
				return fmt.Errorf("invalid receive error")
			}
		case ShortPacket:
			if r.Result != 0 || r.WireLength >= 12 || r.DNSID != 0 {
				return fmt.Errorf("invalid short packet")
			}
		case NoPending, WrongPoint, Accepted:
			if r.Result != 0 || r.WireLength < 12 {
				return fmt.Errorf("invalid reply lookup")
			}
		default:
			return fmt.Errorf("invalid lookup reason")
		}
	case TimerCreate, TimerEnd, ArmEnter, ArmReturn, CancelEnter, CancelReturn, DispatchEnter, DispatchReturn:
		required, allowed = timer, timer|fArm
		if r.Role < InitialSend || r.Role > DelayClose {
			return fmt.Errorf("invalid timer role")
		}
		if r.Role != InitialSend {
			required |= fPending | fAttempt
			allowed |= fPending | fAttempt
		}
		if r.Event == ArmEnter || r.Event == ArmReturn {
			required |= fArm
			allowed |= fDuration
			if r.TimeoutMS > 60000 || (r.Role == InitialSend && r.TimeoutMS != 0) || (r.Role != InitialSend && r.TimeoutMS == 0) {
				return fmt.Errorf("invalid requested duration")
			}
		}
		if r.Event == DispatchEnter || r.Event == DispatchReturn {
			required |= fArm | fCallback
			allowed |= fCallback
			if r.Result < 0 || r.Result > knownEventBits || (r.Result&eventTimeout != 0 && r.Reason != Ordinary) || (r.Result&eventTimeout == 0 && r.Reason != NotTimeout) {
				return fmt.Errorf("invalid dispatch bits/reason")
			}
		} else if r.Reason != Ordinary {
			return fmt.Errorf("invalid timer reason")
		}
		if (r.Event == TimerCreate || r.Event == TimerEnd || r.Event == ArmEnter || r.Event == CancelEnter) && r.Result != 0 {
			return fmt.Errorf("invalid timer entry/boundary result")
		}
		if r.Event == TimerCreate && r.Arm != 0 {
			return fmt.Errorf("new timer has an arm")
		}
	case CallbackEnter, CallbackReturn:
		required, allowed = fService|fCallback, fService|fCallback
		switch r.Reason {
		case InitialCallback:
		case ExpiryCallback, DelayCallback:
			required |= fPending | fAttempt | fTimer | fArm
			allowed = required
			expected := Response
			if r.Reason == DelayCallback {
				expected = DelayClose
			}
			if r.Role != expected {
				return fmt.Errorf("callback timer role mismatch")
			}
		case ServicedCallback:
			required |= fPending | fAttempt
			allowed = required
		case WorkerCallback:
			allowed |= fPending | fAttempt
		default:
			return fmt.Errorf("invalid callback stage")
		}
		if r.Result < netErrorMin || r.Result > 0 {
			return fmt.Errorf("unknown callback result")
		}
	case WorkerOutcome:
		required, allowed = fService|fCallback, fService|fCallback|fPending|fAttempt
		if (r.Reason == BadHeader && r.Result != netTimeout) || (r.Reason == Propagated && (r.Result < netErrorMin || r.Result >= 0)) || (r.Reason == Ordinary && r.Result != 0) || (r.Reason != BadHeader && r.Reason != Propagated && r.Reason != Ordinary) {
			return fmt.Errorf("invalid worker outcome")
		}
	case ServiceAction:
		required, allowed = fService, fService
		if (r.Reason != Retry && r.Reason != EDNSFallback && r.Reason != TCPFallback) || r.Result < 0 || r.Result > 7 {
			return fmt.Errorf("invalid service action")
		}
	default:
		return fmt.Errorf("unknown event")
	}
	m := r.fields()
	if m&required != required || m & ^allowed != 0 {
		return fmt.Errorf("missing or forbidden event field")
	}
	if r.Pending == 0 && r.Attempt != 0 || r.Pending != 0 && r.Attempt == 0 {
		return fmt.Errorf("pending/attempt mismatch")
	}
	if r.Role != NoTimer && r.Timer == 0 || r.Role == NoTimer && r.Timer != 0 {
		return fmt.Errorf("timer/role mismatch")
	}
	return nil
}
