// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
)

type publisherZoneFixture struct {
	*reviewFiles
	closeFault string
}

func (f *publisherZoneFixture) effectiveUID() int64    { return 0 }
func (f *publisherZoneFixture) openLock() (int, error) { return -1, ErrUnavailable }
func (f *publisherZoneFixture) lock(int) error         { return ErrUnavailable }
func (f *publisherZoneFixture) createNext() (int, error) {
	f.calls["create"]++
	fd, err := syscall.Open(f.path(publisherZoneNext), syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0o644)
	if err == nil {
		f.held[fd] = publisherZoneNext
	}
	return fd, err
}
func (f *publisherZoneFixture) renameNext() error {
	f.calls["rename"]++
	if f.fault == "rename" {
		return ErrUnavailable
	}
	return syscall.Rename(f.path(publisherZoneNext), f.path(publisherZoneNames()[8]))
}
func (f *publisherZoneFixture) sync(fd int) error {
	if f.held[fd] == publisherZoneNames()[6] && f.fault == "directory-sync" {
		return ErrUnavailable
	}
	return f.reviewFiles.sync(fd)
}
func (f *publisherZoneFixture) close(fd int) error {
	name := f.held[fd]
	err := f.reviewFiles.close(fd)
	// The harness knows the real close succeeded; source sees uncertainty and
	// must not close that numeric FD again or refund the enclosing root lifetime.
	if err == nil && (f.closeFault == "candidate" && name == publisherZoneNext || f.closeFault == "installed" && name == publisherZoneNames()[8] && f.calls["rename"] > 0) {
		return errors.New("synthetic zone close uncertainty")
	}
	return err
}

type publisherNativeOpsFixture struct {
	t             *testing.T
	zone          *publisherZoneFixture
	fault         string
	steps         []string
	responses     [][]byte
	queries       int
	terminalCalls int
}

func (f *publisherNativeOpsFixture) admission() error {
	if f.fault == "admission" {
		return ErrNativeQualification
	}
	return nil
}
func (f *publisherNativeOpsFixture) command(c publisherCommand) error {
	step := "validator"
	if c.executable == "/usr/local/sbin/nsd-control" {
		step = "reload"
	}
	if c.executable == "/usr/local/sbin/unbound-control" {
		step = "flush"
	}
	f.steps = append(f.steps, step)
	if f.fault == step {
		return ErrUnavailable
	}
	if step == "validator" {
		if !bytes.Equal(mustRead(f.t, f.zone.path(publisherZoneNext)), []byte(installedPublisherZone)) {
			return ErrInput
		}
		if f.fault == "validator-mutation" {
			if err := os.WriteFile(f.zone.path(publisherZoneNext), []byte("retained synthetic changed candidate"), 0o644); err != nil {
				return err
			}
		}
	} else if !bytes.Equal(mustRead(f.t, f.zone.path(publisherZoneNames()[8])), []byte(installedPublisherZone)) {
		return ErrInput
	}
	return nil
}
func (f *publisherNativeOpsFixture) settle(plan publisherNativePlan) ([32]byte, error) {
	f.steps = append(f.steps, "begin")
	if f.fault == "reload" {
		return [32]byte{}, ErrUnavailable
	}
	f.steps = append(f.steps, "settlement")
	if f.fault == "settlement" {
		return [32]byte{}, ErrUnavailable
	}
	if f.fault == "settlement-zero" {
		return [32]byte{}, nil
	}
	if !publisherLivePlan(plan) || plan.serial != 42 || plan.policy.Zone != "home.arpa." || publisherDigest(plan.zone) != publisherDigest([]byte(installedPublisherZone)) || plan.commands[1].arguments[2] != "nomvium_begin" {
		return [32]byte{}, ErrInput
	}
	return [32]byte{1}, nil
}
func (f *publisherNativeOpsFixture) exchange(q publisherDNSQuestion) ([]byte, error) {
	i := f.queries
	f.queries++
	f.steps = append(f.steps, "query")
	if f.fault == "query" && i == 3 {
		return nil, ErrUnavailable
	}
	direct, v6, tcp, soa := i < 8, (i%8)/4 == 1, (i%4)/2 == 1, i%2 == 0
	endpoint := "127.0.0.1:5353"
	if direct && v6 {
		endpoint = "[::1]:5353"
	}
	if !direct {
		endpoint = "127.0.0.1:53"
		if v6 {
			endpoint = "[::1]:53"
		}
	}
	raw := "12340000000100000000000004686f737404686f6d6504617270610000010001"
	if soa {
		raw = "12350000000100000000000004686f6d6504617270610000060001"
	}
	packet, err := hex.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	if !direct {
		packet[2] = 1
	}
	if tcp {
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	if q.endpoint.String() != endpoint || q.tcp != tcp || !bytes.Equal(q.packet, packet) {
		return nil, ErrInput
	}
	answer := bytes.Clone(f.responses[i])
	if f.fault == "query-data" {
		answer[len(answer)-1] ^= 1
	}
	return answer, nil
}
func (f *publisherNativeOpsFixture) terminal() error {
	f.terminalCalls++
	if f.fault == "terminal" {
		return ErrUnavailable
	}
	return nil
}

const initialPublisherZone = "$ORIGIN home.arpa.\nhome.arpa. 60 IN SOA ns.home.arpa. hostmaster.home.arpa. ( 41 3600 600 86400 60 )\nhome.arpa. 60 IN NS ns.home.arpa.\nns.home.arpa. 60 IN A 192.0.2.53\n"
const installedPublisherZone = "$ORIGIN home.arpa.\nhome.arpa. 60 IN SOA ns.home.arpa. hostmaster.home.arpa. ( 42 3600 600 86400 60 )\nhome.arpa. 60 IN NS ns.home.arpa.\nns.home.arpa. 60 IN A 192.0.2.53\nhost.home.arpa. 60 IN A 192.0.2.7\n"

func newPublisherNativeFixture(t *testing.T, mf *publicationFiles) (*publisherNativeIO, *publisherNativeOpsFixture, *publisherZoneFixture) {
	t.Helper()
	f := &reviewFiles{root: mf.root, held: map[int]string{}, calls: map[string]int{}, stableDirectoryLinks: true}
	zone := &publisherZoneFixture{reviewFiles: f}
	if err := os.MkdirAll(f.path(publisherZoneNames()[6]), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path(publisherZoneNames()[8]), []byte(initialPublisherZone), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for fd := range f.held {
			if err := f.nativeVerifierFiles.close(fd); err != nil {
				t.Error(err)
			}
			delete(f.held, fd)
		}
	})
	ops := &publisherNativeOpsFixture{t: t, zone: zone, responses: independentPublisherResponses(t, false)}
	return &publisherNativeIO{files: zone, owned: ops}, ops, zone
}
func TestPublisherActualZoneInstallationAndQuerySequence(t *testing.T) {
	mf, rf, b, m, ctx, p := newPublicationFixture(t)
	native, ops, zone := newPublisherNativeFixture(t, mf)
	l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
	defer l.finish(t)
	if err := runPublisher(rf, mf, l, native); err != nil {
		t.Fatal("connected actual zone install", err)
	}
	if !bytes.Equal(mustRead(t, zone.path(publisherZoneNames()[8])), []byte(installedPublisherZone)) || zone.calls["write"] != 1 || zone.calls["rename"] != 1 || ops.queries != 16 || ops.terminalCalls != 1 {
		t.Fatal("installation/owned I/O count")
	}
	if len(ops.steps) != 20 || ops.steps[0] != "validator" || ops.steps[1] != "begin" || ops.steps[2] != "settlement" || ops.steps[3] != "flush" {
		t.Fatal("unsafe native operation order")
	}
	root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
	if err != nil || root.Phase != "Clean" || root.Serial != 42 || root.AckGeneration != 9 {
		t.Fatal("not connected to actual completion", err)
	}
	if len(zone.held) != 0 || len(rf.held) != 0 || len(mf.held) != 0 {
		t.Fatal("known source descriptors retained on success")
	}
}
func TestPublisherZoneAndNativeStageFailuresPreserveIntent(t *testing.T) {
	for _, fault := range []string{"drift", "short-write", "file-sync", "validator", "validator-mutation", "candidate-close", "rename", "directory-sync", "installed-close", "reload", "settlement", "settlement-zero", "flush", "query", "query-data", "terminal"} {
		t.Run(fault, func(t *testing.T) {
			mf, rf, b, m, ctx, p := newPublicationFixture(t)
			native, ops, zone := newPublisherNativeFixture(t, mf)
			switch fault {
			case "drift":
				if err := os.WriteFile(zone.path(publisherZoneNames()[8]), []byte("retained synthetic drift"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "short-write", "file-sync", "rename", "directory-sync":
				zone.fault = fault
			case "candidate-close":
				zone.closeFault = "candidate"
			case "installed-close":
				zone.closeFault = "installed"
			default:
				ops.fault = fault
			}
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
			defer l.finish(t)
			if runPublisher(rf, mf, l, native) == nil {
				t.Fatal("failure succeeded")
			}
			for _, pipe := range l.pipes {
				_ = pipe.Close()
			}
			_ = l.terminal(false)
			cp, err := ownercheckpoint.Parse(mustRead(t, mf.path(ownerNames()[8])))
			if err != nil {
				t.Fatal(err)
			}
			expected := uint64(9)
			if fault == "terminal" {
				expected = 10
			}
			if cp.Summary().Generation != expected {
				t.Fatal("intent/ack lost")
			}
			root, err := parsePublisherState(mustRead(t, rf.path(publisherNames()[8])), p, publisherDigest(mustRead(t, rf.path(publisherNames()[3]))))
			if err != nil || root.Phase == "Clean" || root.MaxGeneration != 9 || root.ReservedSerial != 42 || len(rf.held) != 1 || rf.calls["close:"+publisherNames()[7]] != 0 {
				t.Fatal("history/native lifetime refunded", err)
			}
			if fault == "drift" && zone.calls["create"] != 0 {
				t.Fatal("drift created candidate")
			}
			beforeReload := fault == "drift" || fault == "short-write" || fault == "file-sync" || fault == "validator" || fault == "validator-mutation" || fault == "candidate-close" || fault == "rename" || fault == "directory-sync" || fault == "installed-close"
			if beforeReload {
				for _, step := range ops.steps {
					if step == "begin" {
						t.Fatal("unproved installation reloaded")
					}
				}
			}
			if (fault == "settlement" || fault == "settlement-zero" || fault == "flush") && ops.queries != 0 {
				t.Fatal("queries bypassed settlement/flush")
			}
		})
	}
}
