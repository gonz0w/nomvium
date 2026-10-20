// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"encoding/base64"
	"fmt"
	"sync"
	"testing"
	"time"
)

type bootstrapReply struct {
	handle *Bootstrap
	err    error
	files  *bootstrapFilesFake
}

type ownedBootstrapCall struct {
	result  chan bootstrapReply
	done    chan struct{}
	entered chan struct{}
	release func()
	group   sync.WaitGroup
}

// Register release/join cleanup before launching any controlled blocked worker.
// Each call owns a separate provider, even if a broken initializer admits two.
func launchBootstrapCall(t *testing.T, call func() bootstrapReply, entered chan struct{}, release func()) *ownedBootstrapCall {
	t.Helper()
	owned := &ownedBootstrapCall{result: make(chan bootstrapReply, 1), done: make(chan struct{}), entered: entered, release: release}
	owned.group.Add(1)
	t.Cleanup(func() {
		owned.release()
		if awaitFixture(t, owned.done, "bootstrap worker cleanup") {
			owned.group.Wait()
		}
	})
	go func() {
		defer close(owned.done)
		defer owned.group.Done()
		owned.result <- call()
	}()
	return owned
}

func (owned *ownedBootstrapCall) take(t *testing.T) bootstrapReply {
	t.Helper()
	if !awaitFixture(t, owned.done, "bootstrap worker completion") {
		t.FailNow()
	}
	owned.group.Wait()
	return <-owned.result
}

func immediateBootstrapCall(t *testing.T, release func(), call func() bootstrapReply) bootstrapReply {
	t.Helper()
	owned := launchBootstrapCall(t, call, nil, release)
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case result := <-owned.result:
		if !awaitFixture(t, owned.done, "immediate bootstrap call") {
			t.FailNow()
		}
		owned.group.Wait()
		return result
	case <-timer.C:
		release()
		if awaitFixture(t, owned.done, "released delayed bootstrap call") {
			owned.group.Wait()
		}
		t.Fatal("bootstrap accessor waited for blocked startup")
		return bootstrapReply{}
	}
}

func TestIndependentBootstrapStateScripts(t *testing.T) {
	fixture := bootstrapLiterals(t)
	for _, script := range fixture.BootstrapCases {
		t.Run(script.ID, func(t *testing.T) {
			var owner bootstrapState
			handles := make(map[string]*Bootstrap)
			identities := make(map[*Manager]string)
			providers := make(map[*Manager]*bootstrapFilesFake)
			history := make([]map[string]any, 0)
			factoryCalls := 0
			selected := "valid"
			var pending *ownedBootstrapCall
			identity := func(m *Manager) string {
				if m == nil {
					return ""
				}
				if label, ok := identities[m]; ok {
					return label
				}
				label := fmt.Sprintf("manager-%d", len(identities)+1)
				identities[m] = label
				return label
			}
			metadata := func(b *Bootstrap) map[string]any {
				m := b.Authentication()
				poisoned := false
				if m != nil && m.state != nil {
					m.state.mu.Lock()
					poisoned = m.state.poisoned
					m.state.mu.Unlock()
				}
				return map[string]any{"manager_identity": identity(m), "policy_reference": b.PolicyReference(), "manager_poisoned": poisoned}
			}
			accept := func(reply bootstrapReply, id string, result map[string]any) {
				result["error"], result["bootstrap_is_nil"] = bootstrapError(reply.err), reply.handle == nil
				if reply.err != nil && reply.handle != nil {
					t.Fatal("error returned a bootstrap handle")
				}
				if reply.files != nil {
					trace, counts, _ := reply.files.snapshot()
					history = append(history, trace...)
					factoryCalls += counts["factory"]
					result["trace"] = trace
				}
				if reply.handle != nil {
					handles[id] = reply.handle
					if reply.files != nil {
						providers[reply.handle.Authentication()] = reply.files
					}
					for key, value := range metadata(reply.handle) {
						result[key] = value
					}
				}
			}
			for _, step := range script.Steps {
				op, id := field(step, "op", ""), field(step, "id", "")
				result := map[string]any{"error": "", "bootstrap_is_nil": true, "trace": make([]map[string]any, 0)}
				switch op {
				case "arrange_loader":
					selected = field(step, "loader", "valid")
				case "start":
					files := newBootstrapFiles(fixture, fixture.LoaderCases[selected].Input)
					call := func() bootstrapReply { b, e := files.start(&owner); return bootstrapReply{b, e, files} }
					var reply bootstrapReply
					if pending != nil && owner.phase.Load() == bootstrapStarting {
						reply = immediateBootstrapCall(t, pending.release, call)
					} else {
						reply = call()
					}
					accept(reply, id, result)
				case "begin_start":
					if pending != nil {
						t.Fatal("fixture already owns a pending startup")
					}
					files := newBootstrapFiles(fixture, fixture.LoaderCases[selected].Input)
					entered, release := make(chan struct{}), make(chan struct{})
					var releaseOnce sync.Once
					unblock := func() { releaseOnce.Do(func() { close(release) }) }
					pending = launchBootstrapCall(t, func() bootstrapReply {
						b, e := owner.start(func() (bootstrapConfig, error) {
							close(entered)
							timer := time.NewTimer(5 * time.Second)
							defer timer.Stop()
							select {
							case <-release:
								return loadVerifier(files, field(files.spec, "target", "openbsd"))
							case <-timer.C:
								return bootstrapConfig{}, ErrUnavailable
							}
						}, files.factory)
						return bootstrapReply{b, e, files}
					}, entered, unblock)
					if !awaitFixture(t, entered, "startup entered private I/O gate") {
						t.FailNow()
					}
					result["private_call_pending"] = true
				case "finish_start":
					if pending == nil {
						t.Fatal("no owned pending startup")
					}
					pending.release()
					reply := pending.take(t)
					pending = nil
					accept(reply, id, result)
				case "current":
					call := func() bootstrapReply { b, e := owner.current(); return bootstrapReply{handle: b, err: e} }
					var reply bootstrapReply
					if pending != nil && owner.phase.Load() == bootstrapStarting {
						reply = immediateBootstrapCall(t, pending.release, call)
					} else {
						reply = call()
					}
					accept(reply, id, result)
				case "copy_handle":
					if source := handles[field(step, "source", "")]; source != nil {
						copy := *source
						handles[id] = &copy
					}
				case "zero_handle":
					if handle := handles[id]; handle != nil {
						*handle = Bootstrap{}
					}
				case "getters":
					for key, value := range metadata(handles[id]) {
						result[key] = value
					}
				case "poison_manager":
					value := owner.value.Load()
					if value == nil || providers[value.manager] == nil {
						t.Fatal("fixture has no published manager")
					}
					providers[value.manager].clockFailure.Store(true)
					public := publicPattern("zero")
					if _, err := value.manager.Lookup(Browser, base64.RawURLEncoding.EncodeToString(public[:])); err != ErrUnavailable {
						t.Fatal("clock failure did not poison shared manager")
					}
				default:
					t.Fatal("unknown independently frozen operation")
				}
				phases := []string{"empty", "starting", "ready", "failed"}
				phase := owner.phase.Load()
				if phase >= uint32(len(phases)) {
					t.Fatal("invalid bootstrap phase")
				}
				result["phase"], result["total_factory_calls"], result["total_calls"] = phases[phase], factoryCalls, len(history)
				compareBootstrap(t, result, step["want"])
			}
		})
	}
}

func TestBootstrapPendingPrivateEntropyNeverPublishes(t *testing.T) {
	fixture := bootstrapLiterals(t)
	files := newBootstrapFiles(fixture, fixture.LoaderCases["valid"].Input)
	var owner bootstrapState
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	pending := launchBootstrapCall(t, func() bootstrapReply {
		b, e := owner.start(func() (bootstrapConfig, error) {
			return loadVerifier(files, "openbsd")
		}, func(principal string, verifier [32]byte) (*Manager, error) {
			_ = files.record(map[string]any{"op": "factory", "principal": principal, "verifier_bytes": byteList(verifier[:])})
			return newManager(principal, verifier, func() (int64, error) { return 0, nil }, func(dst []byte) error {
				close(entered)
				timer := time.NewTimer(5 * time.Second)
				defer timer.Stop()
				select {
				case <-release:
					for i := range dst {
						dst[i] = byte(i)
					}
					return nil
				case <-timer.C:
					return bootstrapFixtureError
				}
			})
		})
		return bootstrapReply{b, e, files}
	}, entered, unblock)
	if !awaitFixture(t, entered, "private epoch entropy gate") {
		t.FailNow()
	}
	if owner.phase.Load() != bootstrapStarting || owner.value.Load() != nil {
		t.Fatal("partial manager published before entropy completed")
	}
	current := immediateBootstrapCall(t, unblock, func() bootstrapReply {
		b, e := owner.current()
		return bootstrapReply{handle: b, err: e}
	})
	otherFiles := newBootstrapFiles(fixture, fixture.LoaderCases["valid"].Input)
	duplicate := immediateBootstrapCall(t, unblock, func() bootstrapReply {
		b, e := otherFiles.start(&owner)
		return bootstrapReply{b, e, otherFiles}
	})
	for _, reply := range []bootstrapReply{current, duplicate} {
		if reply.handle != nil || reply.err != ErrBusy {
			t.Fatal("factory-pending call did not immediately refuse")
		}
	}
	if trace, _, _ := otherFiles.snapshot(); len(trace) != 0 {
		t.Fatal("duplicate attempted configuration I/O")
	}
	trace, counts, _ := files.snapshot()
	compareBootstrap(t, trace, fixture.LoaderCases["valid"].Want["trace"])
	compareBootstrap(t, counts, fixture.LoaderCases["valid"].Want["call_counts"])
	unblock()
	reply := pending.take(t)
	if reply.err != nil || reply.handle == nil {
		t.Fatal("private epoch completion failed")
	}
	next, err := owner.current()
	if err != nil || next.Authentication() != reply.handle.Authentication() || next.PolicyReference() != reply.handle.PolicyReference() {
		t.Fatal("ready getter replaced completed manager")
	}
	if b, err := otherFiles.start(&owner); b != nil || err != ErrInitialized {
		t.Fatal("ready instance reset")
	}
	if after, _, _ := files.snapshot(); len(after) != len(trace) {
		t.Fatal("ready operation repeated factory or I/O")
	}
}
