// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/records"
)

type operatorTransport struct {
	t       *testing.T
	handler *HTTPHandler
	paths   []string
	inspect func(string)
}
type operatorWriter struct {
	*httpFixtureWriter
	inspect func()
}

func (w *operatorWriter) Write(data []byte) (int, error) {
	if w.inspect != nil {
		w.inspect()
	}
	return w.httpFixtureWriter.Write(data)
}

func (tr *operatorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	tr.t.Helper()
	if r.URL.Scheme != "https" {
		tr.t.Fatal("CLI selected unverified/plaintext URL")
	}
	tr.paths = append(tr.paths, r.URL.Path)
	server := r.Clone(r.Context())
	u := *r.URL
	u.Scheme, u.Host = "", ""
	server.URL = &u
	server.RequestURI = u.Path
	server.Host = r.URL.Host
	w := &operatorWriter{httpFixtureWriter: newHTTPFixtureWriter("full")}
	if tr.inspect != nil {
		w.inspect = func() { tr.inspect(r.URL.Path) }
	}
	clock := &httpClock{now: func() time.Time { return time.Unix(1000000, 0) }}
	tr.handler.serve(w, server, clock)
	return &http.Response{StatusCode: w.status, Header: w.header.Clone(), Body: io.NopCloser(bytes.NewReader(w.body)), ContentLength: int64(len(w.body)), Request: r}, nil
}

func operatorHandler(t *testing.T) (*reviewFiles, *Bootstrap, *Manager, *fixtureProvider, *Context, *RecordOwner, *HTTPHandler) {
	t.Helper()
	f, b, m, p, ctx := newReviewFiles(t)
	var c recordOwnerCell
	f.cell = &c
	o, err := c.start(b, f, "openbsd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Retire)
	h, err := NewRecordHTTPHandler(b, o, "127.0.0.1:8787")
	if err != nil {
		t.Fatal(err)
	}
	return f, b, m, p, ctx, o, h
}

func TestOperatorEnrollmentStartupCLIReview(t *testing.T) {
	f, b, m, p, oldCtx := newReviewFiles(t)
	f.stableDirectoryLinks = true // APFS link-count semantics differ; target metadata is explicitly synthetic.
	// Preserve the earlier synthetic checkpoint. Enrollment must see absence.
	if err := os.Rename(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".pre-enrollment-retained"); err != nil {
		t.Fatal(err)
	}
	var enrollment recordOwnerCell
	f.cell = &enrollment
	if err := enrollment.enroll(b, f, "openbsd"); err != nil {
		t.Fatalf("enrollment refused; calls=%v outcome=%v unknown=%v", f.calls, enrollment.store.outcome, enrollment.store.uncertain)
	}
	seed, err := os.ReadFile(f.path(ownerNames()[8]))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seed, reviewCheckpoint(reviewPolicy, 1, 1)) || len(f.held) != 0 || enrollment.active {
		t.Fatal("enrollment granted authority or changed seed")
	}
	if err := m.Logout(oldCtx); err != nil {
		t.Fatal(err)
	}
	var running recordOwnerCell
	f.cell = &running
	o, err := running.start(b, f, "openbsd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(o.Retire)
	h, err := NewRecordHTTPHandler(b, o, "127.0.0.1:8787")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(f.path(ownerNames()[8]))
	if err != nil {
		t.Fatal(err)
	}
	p.arrange(int64(0), []string{"zero", "all255"})
	tr := &operatorTransport{t: t, handler: h}
	tr.inspect = func(path string) {
		if strings.HasPrefix(path, "/records/") {
			o.cell.mu.Lock()
			defer o.cell.mu.Unlock()
			m.state.mu.Lock()
			defer m.state.mu.Unlock()
			if !o.cell.busy || m.state.authenticated != 1 {
				t.Fatal("not one borrowed slot through output")
			}
		}
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	raw := publicPattern("ascending")
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	var output bytes.Buffer
	if err := runRecordCLI(context.Background(), client, "127.0.0.1:8787", strings.NewReader(secret+"\n"), []byte(reviewCandidate), &output); err != nil {
		t.Fatal(err)
	}
	wantPaths := "/auth/cli/login,/records/cli/current,/records/cli/review,/auth/cli/logout"
	if strings.Join(tr.paths, ",") != wantPaths || !strings.Contains(output.String(), "host.home.arpa.") || strings.Contains(output.String(), `"session"`) || strings.Contains(output.String(), secret) {
		t.Fatal("CLI result/path/secret disclosure")
	}
	after, err := os.ReadFile(f.path(ownerNames()[8]))
	if err != nil || !bytes.Equal(after, stored) {
		t.Fatal("review persisted candidate")
	}
	if running.authority.Stamp().Generation != 2 || m.state.authenticated != 0 || running.busy {
		t.Fatal("startup/reservation state")
	}
	for _, r := range m.state.rows {
		if r.serial != 0 {
			t.Fatal("CLI did not log out")
		}
	}
}

func TestOperatorEnrollmentAndProvenanceRefusals(t *testing.T) {
	for _, which := range []string{"existing-state", "existing-next", "missing-initial", "noncanonical", "external", "initial-mismatch", "missing-normal-state"} {
		t.Run(which, func(t *testing.T) {
			f, b, _, _, _ := newReviewFiles(t)
			if which != "existing-state" && which != "initial-mismatch" {
				if err := os.Rename(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".retained"); err != nil {
					t.Fatal(err)
				}
			}
			switch which {
			case "existing-next":
				if err := os.WriteFile(f.path(ownerNext), []byte("retained"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "missing-initial":
				if err := os.Rename(f.path(ownerNames()[9]), f.path(ownerNames()[9])+".retained"); err != nil {
					t.Fatal(err)
				}
			case "noncanonical":
				if err := os.WriteFile(f.path(ownerNames()[9]), []byte(reviewCatalog+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			case "external":
				data := strings.Replace(reviewCandidate, `"kind":"manual","source":""`, `"kind":"external","source":"dhcp"`, 1)
				d, err := records.ParseDraft([]byte(data))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.path(ownerNames()[9]), d.Export(), 0o644); err != nil {
					t.Fatal(err)
				}
			case "initial-mismatch":
				d, err := records.ParseDraft([]byte(reviewCandidate))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.path(ownerNames()[9]), d.Export(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var c recordOwnerCell
			f.cell = &c
			if which == "initial-mismatch" || which == "missing-normal-state" {
				if o, err := c.start(b, f, "openbsd"); err == nil || o != nil {
					t.Fatal("invalid normal startup")
				}
			} else if err := c.enroll(b, f, "openbsd"); err == nil {
				t.Fatal("invalid enrollment")
			}
			if f.calls["create"] != 0 {
				t.Fatal("invalid input wrote next")
			}
		})
	}
}

type operatorBody struct {
	io.Reader
	action func()
	done   bool
}

func (b *operatorBody) Read(dst []byte) (int, error) {
	n, err := b.Reader.Read(dst)
	if err == io.EOF && !b.done {
		b.done = true
		b.action()
	}
	return n, err
}
func (b *operatorBody) Close() error { return nil }

func transferBytes(m *Manager, raw [32]byte) []byte {
	v := transfer(m.state.epoch, CLI, sessionDomain, raw)
	return v[:]
}

func operatorRequest(path, method, body string, ctx *Context, m *Manager) *http.Request {
	r := &http.Request{Method: method, URL: &url.URL{Path: path}, Host: "127.0.0.1:8787", RequestURI: path, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
	if ctx != nil {
		// Locate only the public synthetic token from the existing fixture row.
		// This helper uses known deterministic fixture patterns, never real tokens.
		raw := publicPattern("ascending")
		r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(transferBytes(m, raw)))
	}
	if method == "POST" {
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func TestOperatorTransportBorrowAndFinalAdmission(t *testing.T) {
	for _, which := range []string{"capacity", "logout", "retire", "panic", "short", "oversize", "stale"} {
		t.Run(which, func(t *testing.T) {
			f, _, m, _, ctx, o, h := operatorHandler(t)
			var held []workHandle
			if which == "capacity" {
				for range 15 {
					v, _, err := m.reserveHTTP(authenticatedWork)
					if err != nil {
						t.Fatal(err)
					}
					held = append(held, v)
				}
				defer func() {
					for _, v := range held {
						v.release()
					}
				}()
			}
			stamp := o.cell.authority.Stamp()
			body := `{"incarnation":"` + stamp.Incarnation + `","generation":` + strconv.FormatUint(stamp.Generation, 10) + `,"revision":"` + stamp.Revision + `","candidate":` + reviewCandidate + `}`
			if which == "stale" {
				body = strings.Replace(body, `"generation":8`, `"generation":7`, 1)
			}
			if which == "oversize" {
				body = strings.Repeat("x", 66561)
			}
			r := operatorRequest("/records/cli/review", "POST", body, ctx, m)
			if which == "logout" {
				r.Body = &operatorBody{Reader: strings.NewReader(body), action: func() {
					if err := m.Logout(ctx); err != nil {
						t.Fatal(err)
					}
				}}
			}
			if which == "retire" {
				r.Body = &operatorBody{Reader: strings.NewReader(body), action: o.Retire}
			}
			mode := "full"
			if which == "panic" || which == "short" {
				mode = which
			}
			w := newHTTPFixtureWriter(mode)
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				h.serve(w, r, &httpClock{now: func() time.Time { return time.Unix(1000000, 0) }})
			}()
			want := 200
			switch which {
			case "logout":
				want = 401
			case "retire":
				want = 503
			case "oversize":
				want = 400
			case "stale":
				want = 409
			}
			if w.status != want || w.writes != 1 {
				t.Fatalf("response %d/%d", w.status, w.writes)
			}
			if which == "panic" && recovered == nil || which != "panic" && recovered != nil {
				t.Fatal("unexpected panic outcome")
			}
			if m.state.authenticated != len(held) || o.cell.busy {
				t.Fatal("transport reservation leaked/doubled")
			}
			if which == "retire" && len(f.held) != 0 {
				t.Fatal("retired work not drained")
			}
		})
	}
}

func TestOperatorBrowserFormsAndChannelExclusions(t *testing.T) {
	files, b, m, p, _, o, h := operatorHandler(t)
	p.arrange(int64(0), []string{"zero", "all255"})
	raw := publicPattern("ascending")
	session, err := m.Login(Browser, base64.RawURLEncoding.EncodeToString(raw[:]), nil)
	if err != nil {
		t.Fatal(err)
	}
	stamp := o.cell.authority.Stamp()
	writes := files.calls["create"]
	form := url.Values{"csrf": {session.CSRF()}, "incarnation": {stamp.Incarnation}, "generation": {strconv.FormatUint(stamp.Generation, 10)}, "revision": {stamp.Revision}, "candidate": {reviewCandidate}}
	serve := func(handler *HTTPHandler, path, method, body, origin, cookie, bearer string) *httpFixtureWriter {
		r := operatorRequest(path, method, body, nil, m)
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		if bearer != "" {
			r.Header.Set("Authorization", bearer)
		}
		w := newHTTPFixtureWriter("full")
		handler.serve(w, r, &httpClock{now: func() time.Time { return time.Unix(1000000, 0) }})
		return w
	}
	cookie := sessionCookie + "=" + session.Token()
	current := serve(h, "/records/browser/current", "GET", "", "", cookie, "")
	if current.status != 200 || !bytes.Contains(current.body, []byte("<textarea")) || !bytes.Contains(current.body, []byte("Review candidate")) {
		t.Fatal("browser current form unavailable")
	}
	for _, label := range []string{"<caption>Assigned intended zones</caption>", "<caption>Current intended records</caption>", "No intended records.", "<dt>Observation</dt><dd>Unavailable</dd>"} {
		if !bytes.Contains(current.body, []byte(label)) {
			t.Errorf("browser current page omitted %q", label)
		}
	}
	result := serve(h, "/records/browser/review", "POST", form.Encode(), "http://127.0.0.1:8787", cookie, "")
	if result.status != 200 || !bytes.Contains(result.body, []byte("host.home.arpa.")) || !bytes.Contains(result.body, []byte("No records have been published")) {
		t.Fatal("browser review unavailable")
	}
	for _, label := range []string{"<h2>Record changes</h2>", "Add host", `<th scope="row">After</th>`, "<caption>Snapshots for host</caption>", "<summary>Complete review JSON</summary>", "Current revision", "Candidate revision", "192.0.2.7"} {
		if !bytes.Contains(result.body, []byte(label)) {
			t.Errorf("browser addition has no visible %q", label)
		}
	}
	form.Set("candidate", reviewCatalog)
	unchanged := serve(h, "/records/browser/review", "POST", form.Encode(), "http://127.0.0.1:8787", cookie, "")
	if unchanged.status != 200 || !bytes.Contains(unchanged.body, []byte("No record changes.")) {
		t.Error("no-change review has no explicit empty state")
	}
	if files.calls["create"] != writes || o.cell.authority.Stamp() != stamp {
		t.Fatal("browser review changed durable intent")
	}
	form.Set("csrf", strings.Repeat("A", 43))
	if w := serve(h, "/records/browser/review", "POST", form.Encode(), "http://127.0.0.1:8787", cookie, ""); w.status != 403 {
		t.Fatal("bad CSRF accepted")
	}
	if w := serve(h, "/records/browser/current", "GET", "", "", cookie, "Bearer "+session.Token()); w.status != 403 {
		t.Fatal("browser accepted bearer")
	}
	if w := serve(h, "/records/cli/current", "GET", "", "http://127.0.0.1:8787", "", "Bearer "+session.Token()); w.status != 403 {
		t.Fatal("CLI accepted Origin")
	}
	authOnly, err := NewHTTPHandler(b, "127.0.0.1:8787")
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST"} {
		if w := serve(authOnly, "/records/browser/current", method, "{}", "", cookie, ""); w.status != 404 {
			t.Fatal("auth-only handler exposed owner route")
		}
	}
	if m.state.authenticated != 0 || o.cell.busy {
		t.Fatal("browser work reservation leaked")
	}
}

func TestOperatorBorrowRejectsForgedReleasedAndWrongClass(t *testing.T) {
	_, _, m, _, ctx, o, _ := operatorHandler(t)
	if err := o.beginReserved(ctx, workHandle{}); err != ErrInput {
		t.Fatal("zero reservation admitted")
	}
	wrong, _, err := m.reserveHTTP(loginWork)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.beginReserved(ctx, wrong); err != ErrInput {
		t.Fatal("login reservation admitted as owner work")
	}
	wrong.release()
	released, _, err := m.reserveHTTP(authenticatedWork)
	if err != nil {
		t.Fatal(err)
	}
	released.release()
	if err := o.beginReserved(ctx, released); err != ErrInput {
		t.Fatal("released reservation admitted")
	}
	_, _, other, _, _ := newReviewFiles(t)
	foreign, _, err := other.reserveHTTP(authenticatedWork)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.release()
	if err := o.beginReserved(ctx, foreign); err != ErrInput {
		t.Fatal("wrong Manager reservation admitted")
	}
	if m.state.authenticated != 0 || o.cell.busy {
		t.Fatal("invalid borrow leaked work")
	}
}

type shortCLIOutput struct{ data []byte }

func (w *shortCLIOutput) Write(data []byte) (int, error) {
	w.data = bytes.Clone(data)
	return len(data) - 1, nil
}

func TestLocalOperatorCLIUsesProtectedOwner(t *testing.T) {
	for _, which := range []string{"review", "bad-secret", "bad-frame", "lock-held", "output-failure", "expired"} {
		t.Run(which, func(t *testing.T) {
			f, b, m, p, oldCtx := newReviewFiles(t)
			if err := m.Logout(oldCtx); err != nil {
				t.Fatal(err)
			}
			p.arrange(int64(0), []string{"zero", "all255"})
			var c recordOwnerCell
			f.cell = &c
			raw := publicPattern("ascending")
			secret := base64.RawURLEncoding.EncodeToString(raw[:]) + "\n"
			if which == "bad-secret" {
				secret = strings.Repeat("A", 43) + "\n"
			}
			if which == "bad-frame" {
				secret = "short\n"
			}
			if which == "lock-held" {
				fd, err := f.openLock()
				if err != nil {
					t.Fatal(err)
				}
				if err := f.lock(fd); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := f.close(fd); err != nil {
						t.Error(err)
					}
				}()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if which == "expired" {
				cancel()
			}
			var output bytes.Buffer
			var destination io.Writer = &output
			short := &shortCLIOutput{}
			if which == "output-failure" {
				destination = short
			}
			err := runLocalRecordCLI(ctx, b, &c, f, "openbsd", strings.NewReader(secret), []byte(reviewCandidate), destination)
			if which == "review" {
				if err != nil || !strings.Contains(output.String(), "host.home.arpa.") || c.authority.Stamp().Generation != 8 || !c.cleanupKnown() {
					t.Fatal("local record review unavailable")
				}
			} else if err == nil {
				t.Fatal("invalid local invocation succeeded")
			}
			if (which == "bad-secret" || which == "bad-frame" || which == "expired") && (c.attempted || f.calls["create"] != 0) {
				t.Fatal("unauthenticated CLI advanced startup")
			}
			if which == "lock-held" && f.calls["create"] != 0 {
				t.Fatal("CLI bypassed owner lock")
			}
			if which == "output-failure" && !c.cleanupKnown() {
				t.Fatal("output failure skipped cleanup")
			}
			if m.state.authenticated != 0 || c.busy || strings.Contains(output.String(), strings.TrimSpace(secret)) {
				t.Fatal("CLI leaked secret/reservation")
			}
			for _, row := range m.state.rows {
				if row.serial != 0 {
					t.Fatal("local CLI failed logout")
				}
			}
		})
	}
}

type cliLockAndClockFailure struct {
	ownerFiles
	provider *fixtureProvider
}

func (f cliLockAndClockFailure) openLock() (int, error) {
	f.provider.arrange("error", nil)
	return -1, syscall.EIO
}

func TestLocalOperatorReportsUnknownLogoutAfterStartupRefusal(t *testing.T) {
	f, b, m, p, oldCtx := newReviewFiles(t)
	if err := m.Logout(oldCtx); err != nil {
		t.Fatal(err)
	}
	p.arrange(int64(0), []string{"zero", "all255"})
	var cell recordOwnerCell
	f.cell = &cell
	raw := publicPattern("ascending")
	secret := base64.RawURLEncoding.EncodeToString(raw[:]) + "\n"
	var out bytes.Buffer

	err := runLocalRecordCLI(context.Background(), b, &cell, cliLockAndClockFailure{f, p}, "openbsd", strings.NewReader(secret), nil, &out)
	if err != ErrCLILogoutUnknown || out.Len() != 0 || f.calls["create"] != 0 {
		t.Fatalf("unknown logout after startup refusal must be visible: %v", err)
	}
}

func TestLocalOperatorCancellationStopsSecretReads(t *testing.T) {
	for _, point := range []string{"before-input", "fragment", "nil-input"} {
		t.Run(point, func(t *testing.T) {
			f, b, m, _, oldCtx := newReviewFiles(t)
			if err := m.Logout(oldCtx); err != nil {
				t.Fatal(err)
			}
			var cell recordOwnerCell
			f.cell = &cell
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			raw := publicPattern("ascending")
			input := &cancelCLIInput{reader: strings.NewReader(base64.RawURLEncoding.EncodeToString(raw[:]) + "\n"), fragment: true}
			wantReads := 0
			if point == "before-input" {
				cancel()
			} else if point == "fragment" {
				input.cancel = cancel
				wantReads = 1
			}
			var output bytes.Buffer
			var source io.Reader = input
			if point == "nil-input" {
				source = nil
			}
			err := runLocalRecordCLI(ctx, b, &cell, f, "openbsd", source, nil, &output)
			if err != ErrCLIUnavailable || input.reads != wantReads || cell.attempted || f.calls["create"] != 0 || output.Len() != 0 || m.state.authenticated != 0 {
				t.Fatalf("canceled CLI read secret or started owner: err=%v reads=%d attempted=%t", err, input.reads, cell.attempted)
			}
		})
	}
}

func TestEnrollmentRefusesAppearedState(t *testing.T) {
	f, b, _, _, _ := newReviewFiles(t)
	if err := os.Rename(f.path(ownerNames()[8]), f.path(ownerNames()[8])+".retained"); err != nil {
		t.Fatal(err)
	}
	f.fault = "state-appears"
	var c recordOwnerCell
	f.cell = &c
	if err := c.enroll(b, f, "openbsd"); err == nil {
		t.Fatal("appeared state overwritten")
	}
	data, err := os.ReadFile(f.path(ownerNames()[8]))
	if err != nil || string(data) != "appeared-state-retained" {
		t.Fatal("appeared state not preserved")
	}
	if _, err := os.Stat(f.path(ownerNext)); err != nil || f.calls["rename"] != 0 {
		t.Fatal("next evidence lost or rename attempted")
	}
}
