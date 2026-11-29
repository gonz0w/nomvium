// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

type publisherCompletionOps struct {
	*publisherNativeOpsFixture
	control *publisherOSIO
	last    publisherNativePlan
}

func (f *publisherCompletionOps) admission() error { return f.control.admission() }
func (f *publisherCompletionOps) settle(plan publisherNativePlan) ([32]byte, error) {
	f.last = plan
	return f.control.settle(plan)
}
func (f *publisherCompletionOps) terminal() error {
	if f.publisherNativeOpsFixture.terminal() != nil {
		return ErrUnavailable
	}
	return f.control.terminal()
}

// Actual Manager, durable root/M stores, zone installation, control adapter and
// sealing. Only native child/status/lease/daemon/query boundaries are synthetic;
// no executable, listener, DNS exchange, signal or credential operation runs.
func TestPublisherBoundCompletionConnectedTransaction(t *testing.T) {
	for _, fault := range []string{"success", "pending-success", "queued-only", "queue-error", "queue-empty", "queue-oversize", "status-failed", "status-empty", "status-oversize", "zone", "serial", "hash", "attempt", "spelling", "uppercase", "trailing", "pending-expiry", "helper-exit", "helper-unknown", "stdout-close", "admission-during-status", "lifetime-during-status", "no-completion-authority"} {
		t.Run(fault, func(t *testing.T) {
			mf, rf, b, m, ctx, p := newPublicationFixture(t)
			profile := installSyntheticPublisherExecutables(t, mf, rf, p)
			native, ops, _ := newPublisherNativeFixture(t, mf)
			backend := &publisherBackendFixture{}
			control := &publisherOSIO{policy: p, profile: profile, files: rf, backend: backend, settlement: &publisherSettlementFixture{}, deadline: time.Now().Add(time.Minute)}
			if fault == "no-completion-authority" {
				control.settlement = nil
			}
			if fault == "pending-expiry" {
				control.deadline = time.Now().Add(75 * time.Millisecond)
			}
			joined := &publisherCompletionOps{publisherNativeOpsFixture: ops, control: control}
			native.owned = joined
			var attempt string
			var statusCalls int
			backend.onStart = func(spec publisherProcessSpec) (*publisherProcessFixture, *publisherPipeFixture) {
				if spec.executable != "/usr/local/sbin/nsd-control" || spec.output == nil || spec.management || spec.input != nil || spec.uid != 0 || spec.gid != 0 || len(spec.arguments) < 4 || spec.arguments[0] != "-c" || spec.arguments[1] != "/var/nsd/etc/nsd.conf" {
					t.Fatal("control escaped fixed owned role")
				}
				payload := ""
				proc := &publisherProcessFixture{known: true}
				if spec.arguments[2] == "nomvium_begin" {
					if len(spec.arguments) != 7 || spec.arguments[3] != "home.arpa." || spec.arguments[4] != "42" || spec.arguments[5] != publisherDigest([]byte(installedPublisherZone)) || !digestText(spec.arguments[6]) {
						t.Fatal("begin not bound to durable plan")
					}
					attempt = spec.arguments[6]
					payload = "nomvium1 queued home.arpa. 42 " + publisherDigest([]byte(installedPublisherZone)) + " " + attempt + "\n"
					switch fault {
					case "queued-only":
						payload = "queued\n"
					case "queue-error":
						payload = "error admission\n"
					case "queue-empty":
						payload = ""
					case "queue-oversize":
						payload = strings.Repeat("x", 513)
					}
				} else {
					if spec.arguments[2] != "nomvium_status" || len(spec.arguments) != 4 || spec.arguments[3] != attempt || attempt == "" {
						t.Fatal("status was not tied to begin")
					}
					statusCalls++
					payload = "nomvium1 done home.arpa. 42 " + publisherDigest([]byte(installedPublisherZone)) + " " + attempt + "\n"
					switch fault {
					case "pending-success":
						if statusCalls == 1 {
							payload = strings.Replace(payload, " done ", " pending ", 1)
						}
					case "pending-expiry":
						payload = strings.Replace(payload, " done ", " pending ", 1)
					case "status-failed":
						payload = "failed\n"
					case "status-empty":
						payload = ""
					case "status-oversize":
						payload = strings.Repeat("x", 513)
					case "zone":
						payload = strings.Replace(payload, "home.arpa.", "other.arpa.", 1)
					case "serial":
						payload = strings.Replace(payload, " 42 ", " 41 ", 1)
					case "hash":
						payload = strings.Replace(payload, publisherDigest([]byte(installedPublisherZone)), strings.Repeat("a", 64), 1)
					case "attempt":
						payload = strings.Replace(payload, attempt, strings.Repeat("b", 64), 1)
					case "spelling":
						payload = strings.Replace(payload, " 42 ", " 042 ", 1)
					case "uppercase":
						payload = strings.Replace(payload, publisherDigest([]byte(installedPublisherZone)), strings.ToUpper(publisherDigest([]byte(installedPublisherZone))), 1)
					case "trailing":
						payload += "\n"
					case "helper-exit":
						proc.waitErr = ErrUnavailable
					case "helper-unknown":
						proc.known = false
					case "admission-during-status":
						profile.admitErr = ErrNativeQualification
					case "lifetime-during-status":
						joined.last.reservation.disk.uncertain = true
					}
				}
				if _, err := spec.output.Write([]byte(payload)); err != nil {
					t.Fatal("synthetic pipe write", err)
				}
				if fault == "stdout-close" {
					// Corrupt the fixture's borrowed parent handle. Source must retain
					// ownership when its one Close reports uncertainty; no kernel FD
					// is retried because os.File already invalidates this handle.
					if spec.output.Close() != nil {
						t.Fatal("fixture close")
					}
				}
				return proc, nil
			}
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
			defer l.finish(t)
			err := runPublisher(rf, mf, l, native)
			wantSuccess := fault == "success" || fault == "pending-success"
			if (err == nil) != wantSuccess {
				t.Fatal("completion result", err)
			}
			if wantSuccess {
				if ops.queries != 16 || statusCalls < 1 || control.terminal() != nil {
					t.Fatal("valid completion not connected to query/cleanup")
				}
			} else if ops.queries != 0 {
				t.Fatal("unproved completion reached DNS query")
			}
			if !wantSuccess {
				for _, step := range ops.steps {
					if step == "flush" {
						t.Fatal("unproved completion flushed resolver")
					}
				}
			}
			root, e := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			if e != nil || (root.Phase == "Clean") != wantSuccess && fault != "no-completion-authority" {
				t.Fatal("durable outcome", e)
			}
			if fault == "no-completion-authority" && (backend.calls != 0 || len(rf.held) != 0) {
				t.Fatal("missing native authority caused effects")
			}
			if (fault == "helper-unknown" || fault == "stdout-close") && (control.child == nil || control.terminal() == nil || profile.leases[len(profile.leases)-1].calls != 0) {
				t.Fatal("unknown terminal refunded ownership")
			}
			calls := backend.calls
			if _, e := control.settle(joined.last); e == nil || backend.calls != calls {
				t.Fatal("completion replay started another helper")
			}
			if wantSuccess && !bytes.Equal(mustRead(t, mf.path(publisherZoneNames()[8])), []byte(installedPublisherZone)) {
				t.Fatal("completed another zone")
			}
		})
	}
}
