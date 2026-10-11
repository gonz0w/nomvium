// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import "fmt"

// Mode distinguishes an absent summary from explicitly disabled instrumentation.
type Mode uint8

const (
	Disabled Mode = iota + 1
	Enabled
)

// Summary requires independent collector authentication. The no-query control
// checker parses the research stderr schema; text consistency does not establish
// that these counters came from an owned native process or complete capture.
type Summary struct {
	Mode                Mode
	LastSequence        uint64
	SuccessfulEmissions uint64
	ClockFaults         uint64
	EmissionFaults      uint64
	IdentityFaults      uint64
	StackFaults         uint64
	CapFaults           uint64
	LiveObjects         uint64
}

// Counts describe internally consistent records, not native capability coverage.
type Counts struct {
	Records, Services, Pending, Timers, Sockets, Receives, Callbacks uint64
	ResponseDispatches, DelayDispatches, WorkerConversions           uint64
}

type serviceState struct {
	live          bool
	attempt       uint32
	initialTimers uint64
}
type pendingState struct {
	live           bool
	service        uint64
	attempt        uint32
	timer, socket  uint64
	dns            uint16
	sent, accepted bool
	send           *Record
}
type timerState struct {
	live                   bool
	owner                  Record
	arm                    uint64
	role                   Role
	armed, responseExpired bool
	op                     *Record
}
type socketState struct {
	live bool
	fd   int32
}
type frame struct {
	enter         Record
	workerOutcome bool
}
type checker struct {
	lastID   uint64
	services map[uint64]*serviceState
	pending  map[uint64]*pendingState
	timers   map[uint64]*timerState
	sockets  map[uint64]*socketState
	fds      map[int32]uint64
	stack    []frame
	counts   Counts
}

// CheckRecords verifies canonical shapes, bounded complete lifetimes and the
// final emission counters. It cannot validate CALL/USER/RET, packet correlation,
// compiled behavior or any PROBE-01..08 native result.
func CheckRecords(records []Record, summary Summary) (Counts, error) {
	if len(records) > MaxRecords {
		return Counts{}, fmt.Errorf("record cap exceeded")
	}
	if summary.Mode != Disabled && summary.Mode != Enabled {
		return Counts{}, fmt.Errorf("missing or unknown summary mode")
	}
	if summary.ClockFaults|summary.EmissionFaults|summary.IdentityFaults|summary.StackFaults|summary.CapFaults|summary.LiveObjects != 0 {
		return Counts{}, fmt.Errorf("faulted or incomplete summary")
	}
	if summary.Mode == Disabled {
		if len(records) != 0 || summary.LastSequence != 0 || summary.SuccessfulEmissions != 0 {
			return Counts{}, fmt.Errorf("disabled mode emitted records")
		}
		return Counts{}, nil
	}
	if len(records) == 0 || summary.LastSequence != uint64(len(records)) || summary.SuccessfulEmissions != uint64(len(records)) {
		return Counts{}, fmt.Errorf("missing records or summary disagreement")
	}
	c := checker{services: make(map[uint64]*serviceState), pending: make(map[uint64]*pendingState), timers: make(map[uint64]*timerState), sockets: make(map[uint64]*socketState), fds: make(map[int32]uint64)}
	for i, r := range records {
		if err := r.validate(); err != nil {
			return Counts{}, fmt.Errorf("record %d: %w", i+1, err)
		}
		if r.Sequence != uint64(i+1) || r.Case != records[0].Case || (i > 0 && r.MonotonicNS < records[i-1].MonotonicNS) {
			return Counts{}, fmt.Errorf("record %d: sequence, case or clock discontinuity", i+1)
		}
		if err := c.step(r); err != nil {
			return Counts{}, fmt.Errorf("record %d: %w", i+1, err)
		}
	}
	if len(c.stack) != 0 || len(c.fds) != 0 {
		return Counts{}, fmt.Errorf("incomplete callbacks or sockets")
	}
	for _, s := range c.services {
		if s.live {
			return Counts{}, fmt.Errorf("live service at end")
		}
	}
	for _, p := range c.pending {
		if p.live || p.send != nil {
			return Counts{}, fmt.Errorf("live pending request at end")
		}
	}
	for _, t := range c.timers {
		if t.live || t.op != nil {
			return Counts{}, fmt.Errorf("live timer at end")
		}
	}
	c.counts.Records = uint64(len(records))
	return c.counts, nil
}

func (c *checker) allocate(id uint64) error {
	if id == 0 || id <= c.lastID {
		return fmt.Errorf("reused or non-increasing object/invocation identity")
	}
	c.lastID = id
	return nil
}
func (c *checker) top() uint64 {
	if len(c.stack) == 0 {
		return 0
	}
	return c.stack[len(c.stack)-1].enter.Callback
}
func (c *checker) service(id uint64, live bool) error {
	s := c.services[id]
	if s == nil || live && !s.live {
		return fmt.Errorf("unknown or retired service")
	}
	return nil
}
func (c *checker) request(r Record, live bool) (*pendingState, error) {
	p := c.pending[r.Pending]
	if p == nil || live && !p.live || p.service != r.Service || p.attempt != r.Attempt {
		return nil, fmt.Errorf("unknown, retired or mismatched pending request")
	}
	return p, nil
}
func (c *checker) socket(r Record) error {
	s := c.sockets[r.Socket]
	if s == nil || !s.live || s.fd != r.FD {
		return fmt.Errorf("unknown, retired or mismatched socket binding")
	}
	return nil
}
func snapshotEqual(a, b Record) bool {
	a.Event, b.Event = 0, 0
	a.Sequence, b.Sequence, a.MonotonicNS, b.MonotonicNS = 0, 0, 0, 0
	a.Result, b.Result = 0, 0
	return a == b
}

func (c *checker) step(r Record) error {
	if r.Event == DispatchReturn || r.Event == CallbackReturn {
		if len(c.stack) == 0 {
			return fmt.Errorf("callback return without entry")
		}
		f := c.stack[len(c.stack)-1]
		want := CallbackReturn
		if f.enter.Event == DispatchEnter {
			want = DispatchReturn
		}
		if r.Event != want || !snapshotEqual(f.enter, r) || r.Event == DispatchReturn && r.Result != f.enter.Result {
			return fmt.Errorf("callback return changed snapshot or nesting")
		}
		if f.enter.Reason == WorkerCallback && !f.workerOutcome {
			return fmt.Errorf("worker return without outcome")
		}
		c.stack = c.stack[:len(c.stack)-1]
		// The saved snapshot may name objects retired inside the callback.
		return nil
	}
	if r.Event == WorkerOutcome {
		if len(c.stack) == 0 {
			return fmt.Errorf("worker outcome outside callback")
		}
		f := &c.stack[len(c.stack)-1]
		e := f.enter
		if e.Reason != WorkerCallback || f.workerOutcome || r.Callback != e.Callback || r.Parent != e.Parent || r.Service != e.Service || r.Pending != e.Pending || r.Attempt != e.Attempt {
			return fmt.Errorf("worker outcome changed invocation or ancestry")
		}
		if err := c.service(r.Service, true); err != nil {
			return err
		}
		if e.Result == 0 {
			if r.Reason != Ordinary && r.Reason != BadHeader {
				return fmt.Errorf("worker falsely propagated an error")
			}
			if r.Reason == BadHeader {
				p, err := c.request(r, true)
				if err != nil || !p.accepted {
					return fmt.Errorf("bad-header conversion without accepted request")
				}
				c.counts.WorkerConversions++
			}
		} else if r.Reason != Propagated || r.Result != e.Result {
			return fmt.Errorf("worker error conversion mismatch")
		}
		f.workerOutcome = true
		return nil
	}
	if r.Parent != c.top() {
		return fmt.Errorf("wrong enclosing callback")
	}
	if r.Event == DispatchEnter || r.Event == CallbackEnter {
		if len(c.stack) >= MaxDepth {
			return fmt.Errorf("callback depth exceeded")
		}
		if err := c.enter(r); err != nil {
			return err
		}
		if err := c.allocate(r.Callback); err != nil {
			return err
		}
		c.stack = append(c.stack, frame{enter: r})
		c.counts.Callbacks++
		return nil
	}
	switch r.Event {
	case ServiceCreate:
		if err := c.allocate(r.Service); err != nil {
			return err
		}
		c.services[r.Service] = &serviceState{live: true}
		c.counts.Services++
	case ServiceEnd:
		if err := c.service(r.Service, true); err != nil {
			return err
		}
		if c.services[r.Service].initialTimers != 0 {
			return fmt.Errorf("service ended before initial timer retirement")
		}
		c.services[r.Service].live = false
	case PendingCreate:
		if err := c.service(r.Service, true); err != nil {
			return err
		}
		s := c.services[r.Service]
		if uint64(r.Attempt) != uint64(s.attempt)+1 {
			return fmt.Errorf("missing or reused pending attempt")
		}
		if err := c.allocate(r.Pending); err != nil {
			return err
		}
		s.attempt = r.Attempt
		c.pending[r.Pending] = &pendingState{live: true, service: r.Service, attempt: r.Attempt}
		c.counts.Pending++
	case PendingEnd:
		p, err := c.request(r, true)
		if err != nil {
			return err
		}
		if p.send != nil || p.timer != 0 && c.timers[p.timer].live {
			return fmt.Errorf("pending ended before send/timer completion")
		}
		p.live = false
	case SocketBind:
		if _, exists := c.fds[r.FD]; exists {
			return fmt.Errorf("descriptor already has a live binding")
		}
		if err := c.allocate(r.Socket); err != nil {
			return err
		}
		c.sockets[r.Socket] = &socketState{live: true, fd: r.FD}
		c.fds[r.FD] = r.Socket
		c.counts.Sockets++
	case SocketUnbind:
		if err := c.socket(r); err != nil {
			return err
		}
		c.sockets[r.Socket].live = false
		delete(c.fds, r.FD)
	case SendEnter, SendReturn:
		p, err := c.request(r, true)
		if err != nil {
			return err
		}
		if err := c.service(r.Service, true); err != nil {
			return err
		}
		if err := c.socket(r); err != nil {
			return err
		}
		if p.timer == 0 || !c.timers[p.timer].live {
			return fmt.Errorf("send without a pending timer")
		}
		if r.Event == SendEnter {
			if p.send != nil || p.sent {
				return fmt.Errorf("repeated or overlapping pending send")
			}
			copy := r
			p.send = &copy
		} else {
			if p.send == nil || !snapshotEqual(*p.send, r) {
				return fmt.Errorf("send return changed identity/wire")
			}
			p.send = nil
			if r.Result == 1 {
				p.sent, p.socket, p.dns = true, r.Socket, r.DNSID
			}
		}
	case ReplyLookup:
		if err := c.socket(r); err != nil {
			return err
		}
		if err := c.allocate(r.Receive); err != nil {
			return err
		}
		c.counts.Receives++
		if r.Reason == Accepted || r.Reason == WrongPoint {
			p, err := c.request(r, true)
			if err != nil {
				return err
			}
			if !p.sent || p.accepted || p.dns != r.DNSID {
				return fmt.Errorf("lookup without a unique successful pending send")
			}
			if (r.Reason == Accepted) != (p.socket == r.Socket) {
				return fmt.Errorf("communication-point result contradicts socket binding")
			}
			if r.Reason == Accepted {
				t := c.timers[p.timer]
				if !t.live || !t.armed || (t.role != Response && t.role != DelayClose) || t.op != nil {
					return fmt.Errorf("accepted lookup without a live response arm")
				}
				p.accepted = true
			}
		}
	case TimerCreate:
		if err := c.service(r.Service, true); err != nil {
			return err
		}
		if r.Role == DelayClose {
			return fmt.Errorf("delay-close is a role change, not a new timer")
		}
		if r.Pending != 0 {
			p, err := c.request(r, true)
			if err != nil {
				return err
			}
			if p.timer != 0 {
				return fmt.Errorf("pending already owns a timer")
			}
			p.timer = r.Timer
		}
		if err := c.allocate(r.Timer); err != nil {
			return err
		}
		if r.Role == InitialSend {
			c.services[r.Service].initialTimers++
		}
		c.timers[r.Timer] = &timerState{live: true, owner: r, role: r.Role}
		c.counts.Timers++
	case TimerEnd, ArmEnter, ArmReturn, CancelEnter, CancelReturn:
		return c.timer(r)
	case ServiceAction:
		return c.service(r.Service, true)
	default:
		return fmt.Errorf("unsupported event transition")
	}
	return nil
}

func (c *checker) timerOwner(r Record) (*timerState, error) {
	t := c.timers[r.Timer]
	if t == nil || !t.live || t.owner.Service != r.Service || t.owner.Pending != r.Pending || t.owner.Attempt != r.Attempt {
		return nil, fmt.Errorf("unknown, retired or mismatched timer")
	}
	// Owner ancestry may be retired; the copied timer identity remains live.
	if r.Pending != 0 {
		if _, err := c.request(r, true); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (c *checker) timer(r Record) error {
	t, err := c.timerOwner(r)
	if err != nil {
		return err
	}
	if r.Event == ArmEnter {
		if t.op != nil || t.armed || t.arm == ^uint64(0) || r.Arm != t.arm+1 {
			return fmt.Errorf("overlapping, stale or uncanceled timer arm")
		}
		if r.Role != t.role && !(t.role == Response && r.Role == DelayClose && t.responseExpired) {
			return fmt.Errorf("invalid timer role transition")
		}
		if r.Role != DelayClose {
			if err := c.service(r.Service, true); err != nil {
				return err
			}
		}
		if r.Role == Response {
			p := c.pending[r.Pending]
			if !p.sent || p.accepted {
				return fmt.Errorf("response arm without an unanswered successful send")
			}
		}
		copy := r
		t.op = &copy
		return nil
	}
	if r.Event == ArmReturn || r.Event == CancelReturn {
		want := ArmEnter
		if r.Event == CancelReturn {
			want = CancelEnter
		}
		if t.op == nil || t.op.Event != want || !snapshotEqual(*t.op, r) {
			return fmt.Errorf("timer return changed operation snapshot")
		}
		if r.Result != 0 {
			return fmt.Errorf("event-library operation failed: %d", r.Result)
		}
		t.op = nil
		if r.Event == ArmReturn {
			t.arm, t.role, t.armed, t.responseExpired = r.Arm, r.Role, true, false
		} else {
			t.armed = false
		}
		return nil
	}
	if t.op != nil || r.Role != t.role || r.Arm != t.arm {
		return fmt.Errorf("timer state/role/generation mismatch")
	}
	if r.Event == CancelEnter {
		copy := r
		t.op = &copy
		return nil
	}
	if r.Event == TimerEnd {
		if t.armed {
			return fmt.Errorf("timer retired while armed")
		}
		t.live = false
		if t.role == InitialSend {
			c.services[t.owner.Service].initialTimers--
		}
		return nil
	}
	return fmt.Errorf("invalid timer operation")
}

func (c *checker) enter(r Record) error {
	if r.Event == DispatchEnter {
		t, err := c.timerOwner(r)
		if err != nil {
			return err
		}
		if err := c.service(r.Service, r.Role != DelayClose); err != nil {
			return err
		}
		if t.op != nil || !t.armed || r.Arm != t.arm || r.Role != t.role {
			return fmt.Errorf("dispatch without a successful current arm")
		}
		if r.Pending != 0 && c.pending[r.Pending].accepted {
			return fmt.Errorf("timer dispatch after matched reply")
		}
		if r.Result&eventTimeout != 0 {
			t.armed = false
			if r.Role == Response {
				t.responseExpired = true
				c.counts.ResponseDispatches++
			}
			if r.Role == DelayClose {
				c.counts.DelayDispatches++
			}
		}
		return nil
	}
	if err := c.service(r.Service, r.Reason != DelayCallback); err != nil {
		return err
	}
	if r.Pending != 0 {
		if _, err := c.request(r, true); err != nil {
			return err
		}
	}
	var parent Record
	if len(c.stack) > 0 {
		parent = c.stack[len(c.stack)-1].enter
	}
	switch r.Reason {
	case InitialCallback, ExpiryCallback, DelayCallback:
		role := InitialSend
		if r.Reason == ExpiryCallback {
			role = Response
		}
		if r.Reason == DelayCallback {
			role = DelayClose
		}
		if parent.Event != DispatchEnter || parent.Result&eventTimeout == 0 || parent.Role != role || parent.Service != r.Service || parent.Pending != r.Pending || parent.Attempt != r.Attempt {
			return fmt.Errorf("timer callback lacks its dispatch parent")
		}
		if role != InitialSend && (parent.Timer != r.Timer || parent.Arm != r.Arm) {
			return fmt.Errorf("timer callback changed timer/arm")
		}
		want := int32(0)
		if role == Response {
			want = netTimeout
		}
		if r.Result != want {
			return fmt.Errorf("timer callback error mismatch")
		}
	case ServicedCallback:
		p := c.pending[r.Pending]
		if r.Result == 0 {
			t := c.timers[p.timer]
			if r.Parent != 0 || !p.accepted || t == nil || t.role != Response || t.armed || t.op != nil {
				return fmt.Errorf("successful service callback before accepted cancellation")
			}
		} else if r.Result == netTimeout && (parent.Reason != ExpiryCallback || parent.Pending != r.Pending) {
			return fmt.Errorf("service timeout without expiry callback")
		}
	case WorkerCallback:
		if (parent.Reason != ServicedCallback && parent.Reason != InitialCallback) || parent.Service != r.Service || parent.Pending != r.Pending || parent.Attempt != r.Attempt || (parent.Reason == ServicedCallback && parent.Result != r.Result) {
			return fmt.Errorf("worker delivery changed callback ancestry/error")
		}
	default:
		return fmt.Errorf("invalid callback stage")
	}
	return nil
}
