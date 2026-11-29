// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/nomvium/internal/records"
)

// Synthetic qualification is private to these tests. It projects native
// identity/profile/parent facts, never creates a real child or touches host fd3.
type managementQualificationFixture struct {
	input                        *os.File
	policy                       publisherPolicy
	binding                      publisherBinding
	refused, wrongPair           bool
	admissions, pairs            int
	afterAdmission, afterPairing func()
}

func (q *managementQualificationFixture) admission(input *os.File) error {
	q.admissions++
	if q.refused || input != q.input {
		return ErrNativeQualification
	}
	if q.afterAdmission != nil {
		q.afterAdmission()
	}
	return nil
}
func (q *managementQualificationFixture) pairing(p *publisherPolicy, b publisherBinding) error {
	q.pairs++
	if q.wrongPair || p == nil || *p != q.policy || b != q.binding {
		return ErrNativeQualification
	}
	if q.afterPairing != nil {
		q.afterPairing()
	}
	return nil
}

func TestPairedManagementStartupCancellation(t *testing.T) {
	for _, point := range []string{"admission", "descriptor", "pairing", "bootstrap"} {
		for _, closeFailure := range []bool{false, true} {
			t.Run(point+"/close-failure="+fmt.Sprint(closeFailure), func(t *testing.T) {
				mf, b, input, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				calls := raw.calls()
				if point == "admission" {
					q.afterAdmission = cancel
				}
				if point == "pairing" {
					q.afterPairing = cancel
				}
				if point == "descriptor" {
					original := calls.cloexec
					calls.cloexec = func(fd int) error { err := original(fd); cancel(); return err }
				}
				boots := 0
				source := publisherManagementSource{target: "openbsd", files: mf, raw: calls, bootstrap: func() (*Bootstrap, error) {
					boots++
					if point == "bootstrap" {
						cancel()
					}
					return b, nil
				}}
				raw.closeError = closeFailure
				var startup publisherManagementStartup
				i, err := startup.prepare(ctx, q, input, source)
				t.Cleanup(func() {
					if !i.finished {
						_ = i.finish("Fixture", ErrUnavailable)
					}
				})
				wantBoots := 0
				if point == "bootstrap" {
					wantBoots = 1
				}
				if err == nil || boots != wantBoots || raw.closes != 1 || raw.reads+raw.writes != 0 || managementInputOffset(t, input) != 0 || i.owner.attempted || !i.finished || i.uncertain != closeFailure {
					t.Errorf("canceled startup advanced: err=%v boots=%d closes=%d uncertain=%t", err, boots, raw.closes, i.uncertain)
				}
				if closeFailure && err != ErrCLILogoutUnknown {
					t.Error("uncertain close lost priority", err)
				}
			})
		}
	}
}

func TestPairedManagementRunCancellation(t *testing.T) {
	for _, point := range []string{"admission", "pairing", "hello"} {
		t.Run(point, func(t *testing.T) {
			mf, b, input, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
			calls := raw.calls()
			var startup publisherManagementStartup
			i, err := startup.prepare(context.Background(), q, input, publisherManagementSource{target: "openbsd", files: mf, raw: calls, bootstrap: func() (*Bootstrap, error) { return b, nil }})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if point == "admission" {
				q.afterAdmission = cancel
			}
			if point == "pairing" {
				q.afterPairing = cancel
			}
			if point == "hello" {
				original := calls.read
				calls.read = func(fd int, p []byte) (int, error) { n, e := original(fd, p); cancel(); return n, e }
			}
			err = i.run(ctx)
			if err == nil || raw.writes != 0 || raw.closes != 1 || managementInputOffset(t, input) != 0 || i.owner.attempted || !i.owner.cleanupKnown() {
				t.Errorf("canceled run performed command work: err=%v reads=%d writes=%d offset=%d attempted=%t", err, raw.reads, raw.writes, managementInputOffset(t, input), i.owner.attempted)
			}
			if point != "hello" && raw.reads != 0 || point == "hello" && raw.reads != 1 {
				t.Error("continued canceled Hello reads", raw.reads)
			}
		})
	}
}

func TestPairedRecordInputCancellation(t *testing.T) {
	for _, point := range []string{"nil-context", "before-input", "secret-fragment", "secret-end", "login", "candidate-fragment", "candidate-end"} {
		t.Run(point, func(t *testing.T) {
			mf, b, _, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
			m := b.Authentication()
			serial := m.state.serial
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			input := &cancelCLIInput{reader: strings.NewReader(managementFixtureSecret() + reviewCandidate)}
			if point == "nil-context" {
				ctx = nil
			}
			if point == "before-input" {
				cancel()
			}
			if strings.HasPrefix(point, "secret-") {
				input.cancel = cancel
				input.fragment = point == "secret-fragment"
			}
			var candidate *cancelCLIInput
			if strings.HasPrefix(point, "candidate-") {
				candidate = &cancelCLIInput{reader: strings.NewReader(reviewCandidate), cancel: cancel, fragment: point == "candidate-fragment"}
				input.reader = io.MultiReader(strings.NewReader(managementFixtureSecret()), candidate)
			}
			if point == "login" {
				entropy := m.state.entropy
				m.state.entropy = func(p []byte) error { err := entropy(p); cancel(); return err }
			}
			channel := &publisherManagementRaw{calls: raw.calls()}
			var cell recordOwnerCell
			creates := mf.calls["create"]
			err := runPairedRecordStream(ctx, b, &cell, mf, input, channel, q.binding)
			if err == nil || cell.attempted || mf.calls["create"] != creates || raw.writes != 0 {
				t.Fatalf("canceled input reached owner/reply: err=%v attempted=%t writes=%d", err, cell.attempted, raw.writes)
			}
			wantReads := 1
			if point == "nil-context" || point == "before-input" {
				wantReads = 0
			}
			if candidate == nil && input.reads != wantReads {
				t.Error("continued canceled credential reads", input.reads)
			}
			if candidate != nil && candidate.reads != 1 {
				t.Error("continued canceled candidate reads", candidate.reads)
			}
			wantSerial := serial
			if point == "login" || candidate != nil {
				wantSerial++
			}
			if m.state.serial != wantSerial || m.state.authenticated != 0 {
				t.Fatal("wrong authentication lifecycle")
			}
			for _, row := range m.state.rows {
				if row.serial != 0 {
					t.Fatal("canceled paired command retained a session")
				}
			}
		})
	}
}

type managementRawFixture struct {
	input                                           bytes.Reader
	output                                          bytes.Buffer
	prepares, reads, writes, closes                 int
	prepareError, readError, writeError, closeError bool
}

type managementShortReadFixture struct{ *publicationFiles }

func (f managementShortReadFixture) pread(fd int, data []byte, offset int64) (int, error) {
	n, err := f.publicationFiles.pread(fd, data, offset)
	if f.held[fd] == publisherNames()[8] && n > 0 {
		return n - 1, err
	}
	return n, err
}

func (f *managementRawFixture) calls() *publisherManagementRawCalls {
	check := func(fd int) {
		if fd != 3 {
			panic("fixed descriptor changed")
		}
	}
	return &publisherManagementRawCalls{
		cloexec: func(fd int) error {
			check(fd)
			f.prepares++
			if f.prepareError {
				return ErrUnavailable
			}
			return nil
		},
		read: func(fd int, p []byte) (int, error) {
			check(fd)
			f.reads++
			if f.readError {
				return 0, ErrUnavailable
			}
			return f.input.Read(p)
		},
		write: func(fd int, p []byte) (int, error) {
			check(fd)
			f.writes++
			if f.writeError {
				return 0, ErrUnavailable
			}
			return f.output.Write(p)
		},
		close: func(fd int) error {
			check(fd)
			f.closes++
			if f.closeError {
				return ErrUnavailable
			}
			return nil
		},
	}
}

func managementFixtureInput(t *testing.T, mf *publicationFiles, content string) *os.File {
	t.Helper()
	if err := os.MkdirAll(mf.path("/runtime-fixtures"), 0o700); err != nil {
		t.Fatal(err)
	}
	f := publisherRetainedInput(t, mf, content)
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error("caller-owned fixture stdin close")
		}
	})
	return f
}
func managementFixtureSecret() string {
	raw := publicPattern("ascending")
	return base64.RawURLEncoding.EncodeToString(raw[:]) + "\n"
}
func managementInputOffset(t *testing.T, f *os.File) int64 {
	t.Helper()
	n, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatal("borrowed input unavailable")
	}
	return n
}

func managementBusyFixture(t *testing.T, content string) (*publicationFiles, *Bootstrap, *os.File, *managementQualificationFixture, *managementRawFixture) {
	t.Helper()
	mf, rf, b, _, _, _ := newPublicationFixture(t)
	input := managementFixtureInput(t, mf, content)
	r, err := openPublisherStore(rf, true)
	if err != nil || !r.closeInputs() {
		t.Fatal("root fixture startup")
	}
	ms, cp, err := publisherReadManagement(mf, r.policy, true)
	if err != nil {
		t.Fatal("paired checkpoint fixture")
	}
	next := *r.state
	next.Phase, next.Epoch = "Busy", next.Epoch+1
	next.ManagementGeneration, next.ManagementHash = cp.Summary().Generation, publisherDigest(ms.staged)
	if r.put(next) != nil || !publisherCloseManagementForRoot(r, ms) {
		t.Fatal("root Busy fixture")
	}
	t.Cleanup(r.disk.closeLock)
	binding := publisherBinding{r.state.Epoch, r.state.Policy, r.state.Incarnation, revisionOf(r.state.Catalog)}
	q := &managementQualificationFixture{input: input, policy: *r.policy, binding: binding}
	hello := publisherMessage{Version: 1, Kind: "Hello", Epoch: binding.epoch, Policy: binding.policy, Incarnation: binding.incarnation, Base: binding.base}
	var wire bytes.Buffer
	if publisherWrite(&wire, hello) != nil {
		t.Fatal("Hello fixture")
	}
	f := &managementRawFixture{}
	f.input.Reset(wire.Bytes())
	return mf, b, input, q, f
}

func TestPublisherManagementAdmissionBeforeEffects(t *testing.T) {
	for _, fault := range []string{"missing", "refused", "nil-input", "target", "wrong-input"} {
		t.Run(fault, func(t *testing.T) {
			mf, b, input, fixture, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
			var q publisherManagementQualification = fixture
			if fault == "missing" {
				q = nil
			}
			if fault == "refused" {
				fixture.refused = true
			}
			if fault == "wrong-input" {
				fixture.input = nil
			}
			source := publisherManagementSource{target: "openbsd", files: mf, raw: raw.calls()}
			boots := 0
			source.bootstrap = func() (*Bootstrap, error) { boots++; return b, nil }
			actualInput := input
			if fault == "nil-input" {
				actualInput = nil
			}
			if fault == "target" {
				source.target = "darwin"
			}
			var startup publisherManagementStartup
			i, err := startup.prepare(context.Background(), q, actualInput, source)
			if err == nil || i.run(context.Background()) == nil || boots != 0 || raw.prepares+raw.reads+raw.writes+raw.closes != 0 || managementInputOffset(t, input) != 0 || i.owner.attempted {
				t.Fatal("unqualified child performed effects")
			}
			if again, err := startup.prepare(context.Background(), fixture, input, source); !errors.Is(err, ErrInitialized) || again != i {
				t.Fatal("failed startup retried")
			}
		})
	}
}

func TestPublisherManagementInstalledFactoryMissingQualification(t *testing.T) {
	// The real fixed constructor must reject before touching native fd3, stdin,
	// verifier or stores. This failed global startup is intentionally not reset.
	i, err := prepareInstalledPublisherManagement(context.Background(), nil, nil)
	if err == nil || i == nil || i.channel != nil || i.bootstrap != nil || i.owner.attempted {
		t.Fatal("fixed installed constructor bypassed qualification")
	}
	again, err := prepareInstalledPublisherManagement(context.Background(), nil, nil)
	if !errors.Is(err, ErrInitialized) || again != i {
		t.Fatal("fixed installed startup retried")
	}
}

func TestPublisherManagementPartialStartupRetainsUncertainty(t *testing.T) {
	for _, fault := range []string{"descriptor", "pairing", "reader-short", "reader-close", "bootstrap", "bootstrap-close"} {
		t.Run(fault, func(t *testing.T) {
			mf, b, input, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
			boots := 0
			source := publisherManagementSource{target: "openbsd", files: mf, raw: raw.calls(), bootstrap: func() (*Bootstrap, error) {
				boots++
				if strings.HasPrefix(fault, "bootstrap") {
					return nil, ErrUnavailable
				}
				return b, nil
			}}
			if fault == "descriptor" {
				raw.prepareError = true
			}
			if fault == "pairing" {
				q.wrongPair = true
			}
			if fault == "reader-close" {
				source.files = factoryCloseFixture{mf}
			}
			if fault == "reader-short" {
				source.files = managementShortReadFixture{mf}
			}
			if fault == "bootstrap-close" {
				raw.closeError = true
			}
			var startup publisherManagementStartup
			i, err := startup.prepare(context.Background(), q, input, source)
			if err == nil || raw.closes != 1 || raw.reads+raw.writes != 0 || managementInputOffset(t, input) != 0 || i.owner.attempted {
				t.Fatal("partial startup escaped")
			}
			if (fault == "reader-close" || fault == "bootstrap-close") != i.uncertain {
				t.Fatal("cleanup uncertainty lost")
			}
			if strings.HasPrefix(fault, "bootstrap") && (boots != 1 || i.firstFault != "Bootstrap") {
				t.Fatal("first failure lost")
			}
			if !strings.HasPrefix(fault, "bootstrap") && boots != 0 {
				t.Fatal("bootstrap before trustworthy pairing")
			}
			if i.run(context.Background()) == nil || raw.closes != 1 {
				t.Fatal("partial startup reused/close retried")
			}
		})
	}
}

func TestPublisherManagementBoundHelloAndAuthenticationOrder(t *testing.T) {
	for _, fault := range []string{"hello", "hello-mismatch", "bad-secret", "short-secret", "candidate", "read", "write", "close"} {
		t.Run(fault, func(t *testing.T) {
			content := managementFixtureSecret() + "malformed candidate"
			if fault == "bad-secret" {
				content = strings.Repeat("A", 43) + "\n" + reviewCandidate
			}
			if fault == "short-secret" {
				content = "short"
			}
			mf, b, input, q, raw := managementBusyFixture(t, content)
			if fault == "hello" {
				raw.input.Reset([]byte("bad"))
			}
			if fault == "hello-mismatch" {
				var wire bytes.Buffer
				if publisherWrite(&wire, publisherMessage{Version: 1, Kind: "Hello", Epoch: q.binding.epoch + 1, Policy: q.binding.policy, Incarnation: q.binding.incarnation, Base: q.binding.base}) != nil {
					t.Fatal("fixture Hello")
				}
				raw.input.Reset(wire.Bytes())
			}
			raw.readError = fault == "read"
			raw.writeError = fault == "write"
			raw.closeError = fault == "close"
			var startup publisherManagementStartup
			i, err := startup.prepare(context.Background(), q, input, publisherManagementSource{target: "openbsd", files: mf, raw: raw.calls(), bootstrap: func() (*Bootstrap, error) { return b, nil }})
			if err != nil || i.bootstrap != b {
				t.Fatal("source preparation")
			}
			if i.run(context.Background()) == nil || raw.closes != 1 || i.owner.attempted {
				t.Fatal("refused input reached owner")
			}
			if fault == "hello" || fault == "hello-mismatch" || fault == "read" {
				if managementInputOffset(t, input) != 0 || raw.writes != 0 {
					t.Fatal("Hello failure read credentials")
				}
			} else if fault == "bad-secret" || fault == "short-secret" {
				want := int64(44)
				if fault == "short-secret" {
					want = 5
				}
				if managementInputOffset(t, input) != want {
					t.Fatal("bad auth consumed candidate")
				}
			}
			wantNoApply := fault == "bad-secret" || fault == "short-secret" || fault == "candidate" || fault == "close"
			if wantNoApply && (raw.output.Len() == 0 || raw.writes != 1) {
				t.Fatal("required single NoApply missing")
			}
			if raw.output.Len() > 0 {
				message, e := publisherRead(bytes.NewReader(raw.output.Bytes()))
				if e != nil || message.Kind != "NoApply" || message.Policy != q.binding.policy || raw.writes != 1 {
					t.Fatal("noncanonical refusal output")
				}
			}
			if fault == "close" && (!i.uncertain || i.firstFault != "Stream") {
				t.Fatal("close failure lost original refusal/uncertainty")
			}
			for _, row := range b.Authentication().state.rows {
				if row.serial != 0 {
					t.Fatal("authenticated session not retired")
				}
			}
			if i.run(context.Background()) == nil || raw.closes != 1 {
				t.Fatal("finished child reused")
			}
		})
	}
}

func TestPublisherManagementChangedProtectedPairRefusesBeforeSecret(t *testing.T) {
	for _, changed := range []string{"epoch", "management-generation", "management-hash"} {
		t.Run(changed, func(t *testing.T) {
			mf, b, input, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
			var startup publisherManagementStartup
			i, err := startup.prepare(context.Background(), q, input, publisherManagementSource{target: "openbsd", files: mf, raw: raw.calls(), bootstrap: func() (*Bootstrap, error) { return b, nil }})
			if err != nil {
				t.Fatal("source prepare")
			}
			// Replace only a newly created synthetic protected frame, preserving a valid
			// checksum/shape. Neither the old matching Hello nor an inode-free tuple repairs it.
			state, err := parsePublisherState(mustRead(t, mf.path(publisherNames()[8])), &q.policy, q.binding.policy)
			if err != nil {
				t.Fatal("fixture state")
			}
			switch changed {
			case "epoch":
				state.Epoch++
			case "management-generation":
				state.ManagementGeneration++
			case "management-hash":
				state.ManagementHash = publisherDigest([]byte("different synthetic M frame"))
			}
			if _, err := parsePublisherState(publisherStateBytes(state), &q.policy, q.binding.policy); err != nil {
				t.Fatal("changed state must remain structurally valid")
			}
			if err := os.WriteFile(mf.path(publisherNames()[8]), publisherStateBytes(state), 0o640); err != nil {
				t.Fatal(err)
			}
			if i.run(context.Background()) == nil || raw.reads+raw.writes != 0 || raw.closes != 1 || managementInputOffset(t, input) != 0 || i.owner.attempted {
				t.Fatal("stale pairing reached credentials")
			}
		})
	}
}

func TestPublisherManagementNonBusyStateCannotStart(t *testing.T) {
	for _, phase := range []string{"Clean", "Recovery", "Observed"} {
		t.Run(phase, func(t *testing.T) {
			mf, b, input, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
			state, err := parsePublisherState(mustRead(t, mf.path(publisherNames()[8])), &q.policy, q.binding.policy)
			if err != nil {
				t.Fatal("fixture state")
			}
			state.Phase = phase
			if phase == "Observed" {
				draft, err := records.ParseDraft([]byte(reviewCandidate))
				if err != nil {
					t.Fatal("candidate fixture")
				}
				zone, err := publisherZone(&q.policy, draft, 42)
				if err != nil {
					t.Fatal("zone fixture")
				}
				state.Pending = draft.Export()
				state.PendingGeneration, state.MaxGeneration = 9, 9
				state.PendingSerial, state.ReservedSerial = 42, 42
				state.PendingZoneHash = publisherDigest(zone)
				state.PendingReceipt = publisherDigest([]byte("synthetic completed native observation"))
			}
			if _, err := parsePublisherState(publisherStateBytes(state), &q.policy, q.binding.policy); err != nil {
				t.Fatal("non-Busy fixture must remain structurally valid")
			}
			if err := os.WriteFile(mf.path(publisherNames()[8]), publisherStateBytes(state), 0o640); err != nil {
				t.Fatal(err)
			}
			boots := 0
			var startup publisherManagementStartup
			i, err := startup.prepare(context.Background(), q, input, publisherManagementSource{target: "openbsd", files: mf, raw: raw.calls(), bootstrap: func() (*Bootstrap, error) { boots++; return b, nil }})
			if err == nil || boots != 0 || raw.reads+raw.writes != 0 || raw.closes != 1 || managementInputOffset(t, input) != 0 || i.owner.attempted {
				t.Fatal("non-Busy state admitted child")
			}
		})
	}
}

func TestPublisherManagementRevokedQualificationRefusesBeforeRun(t *testing.T) {
	mf, b, input, q, raw := managementBusyFixture(t, managementFixtureSecret()+reviewCandidate)
	boots := 0
	var startup publisherManagementStartup
	i, err := startup.prepare(context.Background(), q, input, publisherManagementSource{target: "openbsd", files: mf, raw: raw.calls(), bootstrap: func() (*Bootstrap, error) { boots++; return b, nil }})
	if err != nil {
		t.Fatal("source prepare")
	}
	q.refused = true
	if i.run(context.Background()) == nil || boots != 1 || raw.reads+raw.writes != 0 || raw.closes != 1 || managementInputOffset(t, input) != 0 || i.owner.attempted {
		t.Fatal("revoked qualification reached credentials")
	}
	if _, err := startup.prepare(context.Background(), q, input, publisherManagementSource{}); !errors.Is(err, ErrInitialized) || raw.closes != 1 || boots != 1 {
		t.Fatal("revoked startup reset")
	}
}
