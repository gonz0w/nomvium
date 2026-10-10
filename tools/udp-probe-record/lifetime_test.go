// SPDX-License-Identifier: BSD-3-Clause
package udpprobe

import (
	"strings"
	"testing"
)

type fixture struct {
	records []Record
	caseID  uint32
}

func (f *fixture) add(r Record) Record {
	r.Sequence = uint64(len(f.records) + 1)
	r.MonotonicNS = r.Sequence * 100
	r.Case = f.caseID
	if r.Socket == 0 {
		r.FD = -1
	}
	f.records = append(f.records, r)
	return r
}
func (f *fixture) ret(r Record, event Event, result int32) {
	r.Event, r.Result = event, result
	f.add(r)
}
func (f *fixture) timer(event Event, id, arm uint64, role Role, parent uint64, ms uint32) Record {
	r := Record{Event: event, Service: 1, Timer: id, Arm: arm, Role: role, Parent: parent, TimeoutMS: ms}
	if role != InitialSend {
		r.Pending, r.Attempt = 5, 1
	}
	return f.add(r)
}
func (f *fixture) cancel(id, arm uint64, role Role, parent uint64) {
	r := f.timer(CancelEnter, id, arm, role, parent, 0)
	f.ret(r, CancelReturn, 0)
}
func (f *fixture) retireService(parent uint64) {
	f.cancel(2, 1, InitialSend, parent)
	f.timer(TimerEnd, 2, 1, InitialSend, parent, 0)
	f.add(Record{Event: ServiceEnd, Service: 1, Parent: parent})
}
func (f *fixture) prefix() {
	f.add(Record{Event: ServiceCreate, Service: 1})
	f.timer(TimerCreate, 2, 0, InitialSend, 0, 0)
	a := f.timer(ArmEnter, 2, 1, InitialSend, 0, 0)
	f.ret(a, ArmReturn, 0)
	d := f.add(Record{Event: DispatchEnter, Service: 1, Timer: 2, Arm: 1, Role: InitialSend, Callback: 3, Result: 1})
	q := f.add(Record{Event: CallbackEnter, Service: 1, Callback: 4, Parent: 3, Reason: InitialCallback})
	f.add(Record{Event: PendingCreate, Service: 1, Pending: 5, Attempt: 1, Parent: 4})
	f.timer(TimerCreate, 6, 0, Response, 4, 0)
	f.add(Record{Event: SocketBind, Socket: 7, FD: 19, Parent: 4})
	s := f.add(Record{Event: SendEnter, Service: 1, Pending: 5, Attempt: 1, Socket: 7, FD: 19, WireLength: 35, Parent: 4})
	f.ret(s, SendReturn, 1)
	a = f.timer(ArmEnter, 6, 1, Response, 4, 376)
	f.ret(a, ArmReturn, 0)
	f.ret(q, CallbackReturn, 0)
	f.ret(d, DispatchReturn, 1)
}
func positive(caseID uint32, bad bool, wrong bool) []Record {
	f := fixture{caseID: caseID}
	f.prefix()
	nextID := uint64(8)
	if wrong {
		f.add(Record{Event: ReplyLookup, Reason: NoPending, Receive: nextID, Socket: 7, FD: 19, DNSID: 1, WireLength: 51})
		nextID++
	}
	f.add(Record{Event: ReplyLookup, Reason: Accepted, Service: 1, Pending: 5, Attempt: 1, Receive: nextID, Socket: 7, FD: 19, WireLength: 51})
	nextID++
	f.cancel(6, 1, Response, 0)
	s := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Callback: nextID, Reason: ServicedCallback})
	nextID++
	w := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Callback: nextID, Parent: s.Callback, Reason: WorkerCallback})
	out := Record{Event: WorkerOutcome, Service: 1, Pending: 5, Attempt: 1, Callback: w.Callback, Parent: s.Callback}
	if bad {
		out.Reason, out.Result = BadHeader, -2
	}
	f.add(out)
	f.ret(w, CallbackReturn, 0)
	f.retireService(s.Callback)
	f.ret(s, CallbackReturn, 0)
	f.add(Record{Event: SocketUnbind, Socket: 7, FD: 19})
	f.cancel(6, 1, Response, 0)
	f.timer(TimerEnd, 6, 1, Response, 0, 0)
	f.add(Record{Event: PendingEnd, Service: 1, Pending: 5, Attempt: 1})
	return f.records
}
func silent() []Record {
	f := fixture{caseID: 2}
	f.prefix()
	d := f.add(Record{Event: DispatchEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 1, Role: Response, Callback: 8, Result: 1})
	e := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 1, Role: Response, Callback: 9, Parent: 8, Reason: ExpiryCallback, Result: -2})
	s := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Callback: 10, Parent: 9, Reason: ServicedCallback, Result: -2})
	w := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Callback: 11, Parent: 10, Reason: WorkerCallback, Result: -2})
	f.add(Record{Event: WorkerOutcome, Service: 1, Pending: 5, Attempt: 1, Callback: 11, Parent: 10, Reason: Propagated, Result: -2})
	f.ret(w, CallbackReturn, 0)
	f.retireService(10)
	f.ret(s, CallbackReturn, 0)
	f.ret(e, CallbackReturn, 0)
	a := f.timer(ArmEnter, 6, 2, DelayClose, 8, 200)
	f.ret(a, ArmReturn, 0)
	f.ret(d, DispatchReturn, 1)
	d = f.add(Record{Event: DispatchEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 2, Role: DelayClose, Callback: 12, Result: 1})
	e = f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 2, Role: DelayClose, Callback: 13, Parent: 12, Reason: DelayCallback})
	f.add(Record{Event: SocketUnbind, Socket: 7, FD: 19, Parent: 13})
	f.cancel(6, 2, DelayClose, 13)
	f.timer(TimerEnd, 6, 2, DelayClose, 13, 0)
	f.add(Record{Event: PendingEnd, Service: 1, Pending: 5, Attempt: 1, Parent: 13})
	f.ret(e, CallbackReturn, 0)
	f.ret(d, DispatchReturn, 1)
	return f.records
}
func summary(records []Record) Summary {
	return Summary{Mode: Enabled, LastSequence: uint64(len(records)), SuccessfulEmissions: uint64(len(records))}
}
func checkOK(t *testing.T, records []Record) Counts {
	t.Helper()
	counts, err := CheckRecords(records, summary(records))
	if err != nil {
		t.Fatal(err)
	}
	return counts
}
func reject(t *testing.T, records []Record, want string) {
	t.Helper()
	counts, err := CheckRecords(records, summary(records))
	if err == nil || !strings.Contains(err.Error(), want) || counts != (Counts{}) {
		t.Fatalf("counts=%+v err=%v; want %q", counts, err, want)
	}
}
func change(records []Record, event Event, id uint64, fn func(*Record)) []Record {
	r := append([]Record(nil), records...)
	for i := range r {
		if r[i].Event == event && (id == 0 || r[i].Timer == id) {
			fn(&r[i])
			return r
		}
	}
	panic("missing mutation target")
}
func TestCompletePositiveWrongIDBadHeaderAndExpiry(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		records                          []Record
		reads, expiry, delay, conversion uint64
	}{
		{"positive DNS ID zero", positive(1, false, false), 1, 0, 0, 0},
		{"wrong ID then accepted", positive(3, false, true), 2, 0, 0, 0},
		{"worker conversion without expiry", positive(4, true, false), 1, 0, 0, 1},
		{"expiry and retired-service delay-close", silent(), 0, 1, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := checkOK(t, tc.records)
			if c.Services != 1 || c.Pending != 1 || c.Timers != 2 || c.Sockets != 1 || c.Receives != tc.reads || c.ResponseDispatches != tc.expiry || c.DelayDispatches != tc.delay || c.WorkerConversions != tc.conversion {
				t.Fatalf("%+v", c)
			}
		})
	}
}
func TestTimerGenerationAndOperationRejections(t *testing.T) {
	p := positive(1, false, false)
	s := silent()
	for _, tc := range []struct {
		name    string
		records []Record
		want    string
	}{
		{"failed arm", change(p, ArmReturn, 6, func(r *Record) { r.Result = -1 }), "event-library operation failed"},
		{"failed cancel", change(p, CancelReturn, 6, func(r *Record) { r.Result = -1 }), "event-library operation failed"},
		{"missing generation", change(p, ArmEnter, 6, func(r *Record) { r.Arm = 2 }), "stale"},
		{"changed return", change(p, ArmReturn, 6, func(r *Record) { r.TimeoutMS++ }), "changed operation"},
		{"expiry wrong arm", change(s, DispatchEnter, 6, func(r *Record) { r.Arm = 2 }), "successful current arm"},
		{"expiry wrong role", change(s, DispatchEnter, 6, func(r *Record) { r.Role = DelayClose }), "successful current arm"},
		{"false delay role", change(p, ArmEnter, 6, func(r *Record) { r.Role = DelayClose }), "role transition"},
		{"changed dispatch return", change(s, DispatchReturn, 6, func(r *Record) { r.Result = 0; r.Reason = NotTimeout }), "changed snapshot"},
		{"pending before timer retirement", change(p, TimerEnd, 6, func(r *Record) { r.Event = CancelEnter }), "pending ended before"},
	} {
		t.Run(tc.name, func(t *testing.T) { reject(t, tc.records, tc.want) })
	}
	// A complete canceled arm cannot be substituted for the expiry parent.
	f := fixture{caseID: 2}
	f.prefix()
	f.cancel(6, 1, Response, 0)
	f.add(Record{Event: DispatchEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 1, Role: Response, Callback: 8, Result: 1})
	reject(t, f.records, "successful current arm")
}
func TestCallbackAndReplyIdentityRejections(t *testing.T) {
	p := positive(1, false, false)
	for _, tc := range []struct {
		name  string
		event Event
		fn    func(*Record)
		want  string
	}{
		{"bad fd", ReplyLookup, func(r *Record) { r.FD++ }, "socket binding"},
		{"unsent id", ReplyLookup, func(r *Record) { r.DNSID = 1 }, "successful pending send"},
		{"false point mismatch", ReplyLookup, func(r *Record) { r.Reason = WrongPoint }, "contradicts"},
		{"duplicate receive identity", ReplyLookup, func(r *Record) { r.Receive = 7 }, "non-increasing"},
		{"bad attempt", ReplyLookup, func(r *Record) { r.Attempt = 2 }, "pending request"},
		{"wrong callback parent", CallbackEnter, func(r *Record) { r.Parent = 1 }, "enclosing callback"},
		{"worker forged input error", WorkerOutcome, func(r *Record) { r.Reason = Propagated; r.Result = -2 }, "falsely propagated"},
		{"clock backward", WorkerOutcome, func(r *Record) { r.MonotonicNS = 0 }, "clock discontinuity"},
		{"changed case", WorkerOutcome, func(r *Record) { r.Case = 4 }, "case"},
		{"borrowed callback", WorkerOutcome, func(r *Record) { r.Callback = 9 }, "invocation"},
		{"changed return ancestry", CallbackReturn, func(r *Record) { r.Service = 44 }, "changed snapshot"},
	} {
		t.Run(tc.name, func(t *testing.T) { reject(t, change(p, tc.event, 0, tc.fn), tc.want) })
	}
	// Missing worker outcome is not a valid shorter callback chain.
	r := []Record{}
	for _, v := range p {
		if v.Event != WorkerOutcome {
			r = append(r, v)
		}
	}
	for i := range r {
		r[i].Sequence = uint64(i + 1)
	}
	reject(t, r, "worker return without outcome")
}
func TestSummaryCompletenessFaultsAndDisabledMode(t *testing.T) {
	p := positive(1, false, false)
	good := summary(p)
	for _, fn := range []func(*Summary){
		func(s *Summary) { s.Mode = Disabled }, func(s *Summary) { s.LastSequence-- }, func(s *Summary) { s.SuccessfulEmissions++ },
		func(s *Summary) { s.ClockFaults = 1 }, func(s *Summary) { s.EmissionFaults = 1 }, func(s *Summary) { s.IdentityFaults = 1 },
		func(s *Summary) { s.StackFaults = 1 }, func(s *Summary) { s.CapFaults = 1 }, func(s *Summary) { s.LiveObjects = 1 },
	} {
		bad := good
		fn(&bad)
		if c, err := CheckRecords(p, bad); err == nil || c != (Counts{}) {
			t.Fatalf("%+v %+v %v", bad, c, err)
		}
	}
	if _, err := CheckRecords(nil, Summary{Mode: Disabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckRecords(nil, Summary{Mode: Enabled}); err == nil {
		t.Fatal("enabled empty prefix passed")
	}
	for cut := 1; cut < len(p); cut++ {
		truncated := p[:cut]
		if _, err := CheckRecords(truncated, summary(truncated)); err == nil {
			t.Fatalf("prefix %d passed", cut)
		}
	}
	if _, err := CheckRecords(make([]Record, MaxRecords+1), Summary{}); err == nil {
		t.Fatal("oversize stream passed")
	}
}
func TestFDReuseNeedsFreshBindingAndSavedReturnsAllowRetirement(t *testing.T) {
	p := positive(1, false, false)
	f := fixture{caseID: 1, records: p}
	f.add(Record{Event: SocketBind, Socket: 11, FD: 19})
	f.add(Record{Event: SocketUnbind, Socket: 11, FD: 19})
	if c := checkOK(t, f.records); c.Sockets != 2 {
		t.Fatal(c)
	}
	reject(t, change(f.records, SocketBind, 0, func(r *Record) { r.Socket = 1 }), "non-increasing")
	// The silent fixture returns from both callbacks after pending/timer deletion.
	checkOK(t, silent())
}
func TestLinearMaximumBoundAndUnsignedIDBoundary(t *testing.T) {
	r := make([]Record, 0, MaxRecords)
	for i := 0; i < MaxRecords/2; i++ {
		id := uint64(i + 1)
		r = append(r, Record{Event: ServiceCreate, Service: id, FD: -1, Sequence: uint64(len(r) + 1), Case: 1})
		r = append(r, Record{Event: ServiceEnd, Service: id, FD: -1, Sequence: uint64(len(r) + 1), Case: 1})
	}
	if c := checkOK(t, r); c.Records != MaxRecords {
		t.Fatal(c)
	}
	checkOK(t, []Record{{Event: ServiceCreate, Service: ^uint64(0), FD: -1, Sequence: 1, Case: 1}, {Event: ServiceEnd, Service: ^uint64(0), FD: -1, Sequence: 2, Case: 1}})
}

func TestNestedRetryCreationAndLateSavedReturns(t *testing.T) {
	base := silent()
	f := fixture{caseID: 2}
	for _, r := range base {
		if r.Event == WorkerOutcome {
			// Mesh dispatch creates another service inside the old worker call.
			f.add(Record{Event: ServiceCreate, Service: 12, Parent: 11})
			f.add(Record{Event: TimerCreate, Service: 12, Timer: 13, Role: InitialSend, Parent: 11})
			x := f.add(Record{Event: CancelEnter, Service: 12, Timer: 13, Role: InitialSend, Parent: 11})
			f.ret(x, CancelReturn, 0)
			f.add(Record{Event: TimerEnd, Service: 12, Timer: 13, Role: InitialSend, Parent: 11})
			f.add(Record{Event: ServiceEnd, Service: 12, Parent: 11})
		}
		// Avoid reusing the IDs allocated by that nested creation.
		if r.Callback >= 12 {
			r.Callback += 2
		}
		if r.Parent >= 12 {
			r.Parent += 2
		}
		f.add(r)
	}
	c := checkOK(t, f.records)
	if c.Services != 2 || c.Timers != 3 {
		t.Fatal(c)
	}
	// A changed saved return cannot borrow a different service's identity.
	reject(t, change(f.records, DispatchReturn, 6, func(r *Record) { r.Service = 12 }), "changed snapshot")
}

func TestRearmCancellationAndInactiveTimerDelete(t *testing.T) {
	f := fixture{caseID: 1}
	f.add(Record{Event: ServiceCreate, Service: 1})
	f.timer(TimerCreate, 2, 0, InitialSend, 0, 0)
	x := f.timer(ArmEnter, 2, 1, InitialSend, 0, 0)
	f.ret(x, ArmReturn, 0)
	f.cancel(2, 1, InitialSend, 0)
	x = f.timer(ArmEnter, 2, 2, InitialSend, 0, 0)
	f.ret(x, ArmReturn, 0)
	f.cancel(2, 2, InitialSend, 0)
	f.timer(TimerEnd, 2, 2, InitialSend, 0, 0)
	f.add(Record{Event: ServiceEnd, Service: 1})
	checkOK(t, f.records)
	// Re-arm cannot stand in for the old arm's required implicit disable.
	bad := append([]Record(nil), f.records...)
	bad = append(bad[:4], bad[6:]...)
	for i := range bad {
		bad[i].Sequence = uint64(i + 1)
	}
	reject(t, bad, "uncanceled timer arm")
}

func TestCallbackStackBoundAndNonTimeoutEvent(t *testing.T) {
	f := fixture{caseID: 1}
	f.add(Record{Event: ServiceCreate, Service: 1})
	f.timer(TimerCreate, 2, 0, InitialSend, 0, 0)
	parent := uint64(0)
	for i := 0; i <= MaxDepth; i++ {
		x := f.timer(ArmEnter, 2, uint64(i+1), InitialSend, parent, 0)
		f.ret(x, ArmReturn, 0)
		parent = f.add(Record{Event: DispatchEnter, Service: 1, Timer: 2, Arm: uint64(i + 1), Role: InitialSend, Callback: uint64(i + 3), Parent: parent, Result: 1}).Callback
	}
	reject(t, f.records, "depth exceeded")
	f = fixture{caseID: 1}
	f.add(Record{Event: ServiceCreate, Service: 1})
	f.timer(TimerCreate, 2, 0, InitialSend, 0, 0)
	x := f.timer(ArmEnter, 2, 1, InitialSend, 0, 0)
	f.ret(x, ArmReturn, 0)
	d := f.add(Record{Event: DispatchEnter, Service: 1, Timer: 2, Arm: 1, Role: InitialSend, Callback: 3, Reason: NotTimeout, Result: 2})
	f.ret(d, DispatchReturn, 2)
	// Rejected non-timeout readiness leaves the original timer armed.
	f.cancel(2, 1, InitialSend, 0)
	f.timer(TimerEnd, 2, 1, InitialSend, 0, 0)
	f.add(Record{Event: ServiceEnd, Service: 1})
	checkOK(t, f.records)
}

func TestQueuedAllocationFailureAndFDReuseCannotBorrowRetiredBinding(t *testing.T) {
	f := fixture{caseID: 1}
	f.add(Record{Event: ServiceCreate, Service: 1})
	f.add(Record{Event: PendingCreate, Service: 1, Pending: 2, Attempt: 1, Reason: Queued})
	f.timer(TimerCreate, 3, 0, Response, 0, 0) // Rewrite the helper's fixed fixture ancestry.
	f.records[len(f.records)-1].Pending = 2
	f.cancel(3, 0, Response, 0)
	f.records[len(f.records)-2].Pending = 2
	f.records[len(f.records)-1].Pending = 2
	f.timer(TimerEnd, 3, 0, Response, 0, 0)
	f.records[len(f.records)-1].Pending = 2
	f.add(Record{Event: PendingEnd, Service: 1, Pending: 2, Attempt: 1})
	f.add(Record{Event: ServiceEnd, Service: 1})
	checkOK(t, f.records)
	p := positive(1, false, false)
	f = fixture{caseID: 1, records: p}
	f.add(Record{Event: SocketBind, Socket: 11, FD: 19})
	f.add(Record{Event: SocketUnbind, Socket: 7, FD: 19})
	reject(t, f.records, "retired or mismatched socket")
}

func TestLateReplyCancelsDelayCloseWithoutRevivingService(t *testing.T) {
	base := silent()
	f := fixture{caseID: 2}
	for _, r := range base {
		if r.Event == DispatchEnter && r.Role == DelayClose {
			break
		}
		f.add(r)
	}
	f.add(Record{Event: ReplyLookup, Reason: Accepted, Service: 1, Pending: 5, Attempt: 1, Receive: 12, Socket: 7, FD: 19, WireLength: 51})
	f.cancel(6, 2, DelayClose, 0)
	f.add(Record{Event: SocketUnbind, Socket: 7, FD: 19})
	f.cancel(6, 2, DelayClose, 0)
	f.timer(TimerEnd, 6, 2, DelayClose, 0, 0)
	f.add(Record{Event: PendingEnd, Service: 1, Pending: 5, Attempt: 1})
	c := checkOK(t, f.records)
	if c.ResponseDispatches != 1 || c.DelayDispatches != 0 || c.Receives != 1 {
		t.Fatal(c)
	}
	// Matching late bytes cannot reopen the ended service or invoke its callback.
	bad := append([]Record(nil), f.records...)
	late := Record{Event: CallbackEnter, Reason: ServicedCallback, Service: 1, Pending: 5, Attempt: 1, Callback: 13, FD: -1, Case: 2, Sequence: bad[len(bad)-1].Sequence + 1, MonotonicNS: bad[len(bad)-1].MonotonicNS}
	bad = append(bad, late)
	reject(t, bad, "retired service")
}

func TestWrongCommunicationPointDoesNotConsumePendingReply(t *testing.T) {
	base := positive(1, false, false)
	f := fixture{caseID: 1}
	inserted := false
	for _, r := range base {
		if r.Event == ReplyLookup && !inserted {
			f.add(Record{Event: SocketBind, Socket: 8, FD: 20})
			f.add(Record{Event: ReplyLookup, Reason: WrongPoint, Service: 1, Pending: 5, Attempt: 1, Receive: 9, Socket: 8, FD: 20, WireLength: 51})
			f.add(Record{Event: SocketUnbind, Socket: 8, FD: 20})
			inserted = true
		}
		if r.Receive == 8 {
			r.Receive = 10
		}
		if r.Callback == 9 {
			r.Callback = 11
		} else if r.Callback == 10 {
			r.Callback = 12
		}
		if r.Parent == 9 {
			r.Parent = 11
		}
		f.add(r)
	}
	c := checkOK(t, f.records)
	if c.Receives != 2 || c.Sockets != 2 {
		t.Fatal(c)
	}
}

func TestConcurrentIndependentAnalyses(t *testing.T) {
	r := silent()
	want := checkOK(t, r)
	results := make(chan bool, 8)
	for worker := 0; worker < 8; worker++ {
		go func() {
			ok := true
			for n := 0; n < 20; n++ {
				got, err := CheckRecords(r, summary(r))
				if err != nil || got != want {
					ok = false
					break
				}
			}
			results <- ok
		}()
	}
	for worker := 0; worker < 8; worker++ {
		if !<-results {
			t.Fatal("concurrent analysis changed results")
		}
	}
}

func TestLateReplyCannotBorrowStillLiveServiceForSuccess(t *testing.T) {
	f := fixture{caseID: 2}
	f.prefix()
	d := f.add(Record{Event: DispatchEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 1, Role: Response, Callback: 8, Result: 1})
	e := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 1, Role: Response, Callback: 9, Parent: 8, Reason: ExpiryCallback, Result: -2})
	s := f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Callback: 10, Parent: 9, Reason: ServicedCallback, Result: -2})
	f.add(Record{Event: ServiceAction, Service: 1, Parent: 10, Reason: EDNSFallback, Result: 5})
	f.ret(s, CallbackReturn, 0)
	f.ret(e, CallbackReturn, 0)
	a := f.timer(ArmEnter, 6, 2, DelayClose, 8, 200)
	f.ret(a, ArmReturn, 0)
	f.ret(d, DispatchReturn, 1)
	f.add(Record{Event: ReplyLookup, Reason: Accepted, Service: 1, Pending: 5, Attempt: 1, Receive: 11, Socket: 7, FD: 19, WireLength: 51})
	f.cancel(6, 2, DelayClose, 0)
	f.add(Record{Event: CallbackEnter, Service: 1, Pending: 5, Attempt: 1, Callback: 12, Reason: ServicedCallback})
	reject(t, f.records, "successful service callback")
}

func TestMatchedLookupCannotAlsoBecomeResponseExpiry(t *testing.T) {
	f := fixture{caseID: 1}
	f.prefix()
	f.add(Record{Event: ReplyLookup, Reason: Accepted, Service: 1, Pending: 5, Attempt: 1, Receive: 8, Socket: 7, FD: 19, WireLength: 51})
	f.add(Record{Event: DispatchEnter, Service: 1, Pending: 5, Attempt: 1, Timer: 6, Arm: 1, Role: Response, Callback: 9, Result: 1})
	reject(t, f.records, "dispatch after matched reply")
}

func TestMissingSummaryCannotImpersonateDisabledMode(t *testing.T) {
	for _, s := range []Summary{{}, {Mode: 3}, {Mode: 255}} {
		if c, err := CheckRecords(nil, s); err == nil || c != (Counts{}) {
			t.Fatalf("unknown summary passed: %+v %+v %v", s, c, err)
		}
	}
}
