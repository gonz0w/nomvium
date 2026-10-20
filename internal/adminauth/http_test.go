// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"testing"
	"time"
)

// All valid instances use the private deterministic providers. The verifier
// below is the earlier independent literal for public bytes ascending 0..31.
func httpFixture(t testing.TB, fixture map[string]any) (*Manager, *fixtureProvider, *Bootstrap, *HTTPHandler) {
	t.Helper()
	p := &fixtureProvider{now: int64(0), draws: []string{"ascending"}}
	if n := fixture["now"]; n != nil {
		p.now = n
	}
	if epoch, ok := fixture["epoch"].(string); ok {
		p.draws = []string{epoch}
	}
	m, err := newManager(field(fixture, "principal", "admin"), literalDigest("dd71ad913172606bd805aa4c4b55ee8e268dcce4ed47b6624be7e5ce938d9666"), p.clock, p.entropy)
	if err != nil {
		t.Fatal(err)
	}
	if seeds, ok := fixture["seed"].([]any); ok {
		for _, v := range seeds {
			seed := v.(map[string]any)
			now := any(int64(0))
			if seed["now"] != nil {
				now = seed["now"]
			}
			draws := list(seed, "draws")
			if draws == nil {
				draws = []string{"ascending", "all255"}
			}
			p.arrange(now, draws)
			raw := publicPattern("ascending")
			if _, err := m.Login(Channel(number(seed["channel"])), base64.RawURLEncoding.EncodeToString(raw[:]), nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	s := m.state
	if n := fixture["login_slots"]; n != nil {
		s.slots = int(number(n))
	}
	if n := fixture["budget"]; n != nil {
		s.budget = number(n)
	}
	if n := fixture["serial"]; n != nil {
		s.serial, _ = strconv.ParseUint(string(n.(json.Number)), 10, 64)
	}
	if fixture["full_table"] == true {
		for i := 1; i <= 64; i++ {
			raw := publicPattern([]string{"zero", "ascending", "all255"}[i%3])
			s.rows[i-1] = row{serial: uint64(i), channel: Browser, token: transfer(s.epoch, Browser, sessionDomain, raw), csrf: transfer(s.epoch, Browser, csrfDomain, raw), issued: s.last, used: s.last}
		}
		s.serial = 64
	}
	if fixture["poisoned"] == true {
		s.poisoned = true
		s.rows = [64]row{}
	}
	b := &Bootstrap{value: &bootstrapValue{manager: m, policy: "public-fixture-policy"}}
	authority := field(fixture, "authority", "127.0.0.1:8080")
	var h *HTTPHandler
	if authority != "" {
		h, err = NewHTTPHandler(b, authority)
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := fixture["auth_slots"]; n != nil {
		s.http.authenticated = int(number(n))
	}
	return m, p, b, h
}

func httpLiteralFixture(t testing.TB) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/http-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err = d.Decode(&f); err != nil {
		t.Fatal(err)
	}
	if f["schema"] != "nomvium-admin-http-independent-v1" {
		t.Fatal("wrong HTTP fixture schema")
	}
	return f
}
func httpObject(m map[string]any, k string) map[string]any {
	if v, ok := m[k].(map[string]any); ok {
		return v
	}
	return map[string]any{}
}
func httpStrings(v any) []string {
	var out []string
	for _, a := range v.([]any) {
		out = append(out, a.(string))
	}
	return out
}
func httpEqual(t testing.TB, label string, got, want any) {
	t.Helper()
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if !bytes.Equal(a, b) {
		t.Fatalf("%s\ngot  %s\nwant %s", label, a, b)
	}
}
func httpSnapshot(m *Manager, p *fixtureProvider) map[string]any {
	out := logicalState(m, p)
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	out["authenticated_slots_held"] = 0
	out["bound_authority"] = ""
	if s.http != nil {
		out["authenticated_slots_held"] = s.http.authenticated
		out["bound_authority"] = s.http.authority
	}
	rows := []any{}
	for _, r := range s.rows {
		if r.serial != 0 {
			rows = append(rows, map[string]any{"serial": r.serial, "channel": r.channel, "issued_ns": r.issued, "used_ns": r.used, "token_bytes": asciiValues(encodeHTTPToken(r.token)), "csrf_bytes": asciiValues(encodeHTTPToken(r.csrf)), "live": s.live(&r)})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].(map[string]any)["serial"].(uint64) < rows[j].(map[string]any)["serial"].(uint64)
	})
	out["rows"] = rows
	return out
}

type httpFixtureBody struct {
	material              []byte
	plan                  []any
	one                   bool
	offset, calls, closes int
	buffers               []int
}

func (b *httpFixtureBody) Read(dst []byte) (int, error) {
	b.calls++
	b.buffers = append(b.buffers, len(dst))
	n := len(b.material) - b.offset
	var err error = io.EOF
	var item map[string]any
	if b.plan != nil {
		if b.calls <= len(b.plan) {
			item = b.plan[b.calls-1].(map[string]any)
		} else {
			item = map[string]any{"n": int64(0), "error": "EOF"}
		}
		n = int(number(item["n"]))
		err = nil
		if item["error"] == "EOF" {
			err = io.EOF
		} else if item["error"] != nil {
			err = errors.New("synthetic I/O error")
		}
	} else if b.one {
		if n > 0 {
			n = 1
			err = nil
		} else {
			n = 0
		}
	}
	if n >= 0 && n <= len(dst) {
		raw := b.material[b.offset:]
		if item != nil && item["bytes"] != nil {
			raw = []byte(asciiLiteral(item["bytes"]))
		}
		for i := 0; i < n; i++ {
			dst[i] = 'x'
			if i < len(raw) {
				dst[i] = raw[i]
			}
		}
		b.offset += n
		if b.offset > len(b.material) {
			b.offset = len(b.material)
		}
	}
	return n, err
}
func (b *httpFixtureBody) Close() error { b.closes++; return nil }

type httpFixtureWriter struct {
	header         http.Header
	status, writes int
	body           []byte
	mode, failure  string
	setters        []string
	deadlineTimes  []time.Time
	count          int
	writeError     string
	writePanic     bool
}

func newHTTPFixtureWriter(mode string) *httpFixtureWriter {
	return &httpFixtureWriter{header: make(http.Header), mode: mode, setters: []string{}}
}
func (w *httpFixtureWriter) Header() http.Header    { return w.header }
func (w *httpFixtureWriter) WriteHeader(status int) { w.status = status }
func (w *httpFixtureWriter) Write(b []byte) (int, error) {
	w.writes++
	w.body = append([]byte(nil), b...)
	if w.mode == "panic" {
		w.writePanic = true
		panic("synthetic output panic")
	}
	w.count = len(b)
	if w.mode == "short" && w.count > 0 {
		w.count--
	}
	if w.mode == "error" {
		w.count = 0
		w.writeError = "synthetic I/O error"
		return 0, errors.New(w.writeError)
	}
	return w.count, nil
}
func (w *httpFixtureWriter) SetReadDeadline(deadline time.Time) error {
	w.deadlineTimes = append(w.deadlineTimes, deadline)
	w.setters = append(w.setters, "read+5s")
	if w.failure == "read+5s" {
		return http.ErrNotSupported
	}
	return nil
}
func (w *httpFixtureWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadlineTimes = append(w.deadlineTimes, deadline)
	w.setters = append(w.setters, "write+10s")
	if w.failure == "write+10s" {
		return http.ErrNotSupported
	}
	return nil
}

type httpFixtureContext struct {
	context.Context
	checks    []string
	index     int
	current   string
	cancel    string
	cancelled bool
}

func (c *httpFixtureContext) Err() error {
	if c.index >= len(c.checks) {
		panic("unexpected HTTP checkpoint")
	}
	c.current = c.checks[c.index]
	c.index++
	if c.current == c.cancel {
		c.cancelled = true
	}
	if c.cancelled {
		return context.Canceled
	}
	return nil
}

func httpRequest(spec map[string]any, b *httpFixtureBody) *http.Request {
	if spec["nil_request"] == true {
		return nil
	}
	u := &url.URL{Path: field(spec, "path", "")}
	for k, v := range httpObject(spec, "url") {
		switch k {
		case "Scheme":
			u.Scheme = v.(string)
		case "Host":
			u.Host = v.(string)
		case "Opaque":
			u.Opaque = v.(string)
		case "User":
			u.User = url.User(v.(string))
		case "RawPath":
			u.RawPath = v.(string)
		case "RawQuery":
			u.RawQuery = v.(string)
		case "ForceQuery":
			u.ForceQuery = v.(bool)
		case "Fragment":
			u.Fragment = v.(string)
		case "RawFragment":
			u.RawFragment = v.(string)
		}
	}
	if spec["url_none"] == true {
		u = nil
	}
	proto := spec["proto"].([]any)
	r := &http.Request{Method: spec["method"].(string), Host: spec["host"].(string), URL: u, RequestURI: spec["request_uri"].(string), ProtoMajor: int(number(proto[0])), ProtoMinor: int(number(proto[1])), ContentLength: number(spec["content_length"]), Header: make(http.Header)}
	for _, v := range spec["headers"].([]any) {
		v := v.(map[string]any)
		values := []string{}
		for _, a := range v["values_bytes"].([]any) {
			values = append(values, asciiLiteral(a))
		}
		r.Header[v["name"].(string)] = values
	}
	switch spec["body_kind"] {
	case "NoBody":
		r.Body = http.NoBody
	case "bytes":
		r.Body = b
	}
	if spec["tls"] == true {
		r.TLS = &tls.ConnectionState{}
	}
	if v, ok := spec["transfer_encoding"].([]any); ok {
		r.TransferEncoding = httpStrings(v)
	}
	if spec["trailer"] != nil {
		r.Trailer = http.Header{"X-Fixture": []string{"x"}}
	}
	return r
}

// Phase names come from the frozen model solely as an ordered private fault
// schedule. Only actual provider/I/O counts, output bytes and state are asserted;
// model-only slot/native/owner annotations are not presented as instrumentation.
func replayHTTPRequest(t testing.TB, m *Manager, p *fixtureProvider, h *HTTPHandler, input, want map[string]any) {
	t.Helper()
	spec := httpObject(input, "request")
	if v, ok := input["resolved_request"].(map[string]any); ok {
		spec = v
	}
	options := httpObject(input, "io")
	calls := httpObject(want, "calls")
	phases := httpStrings(calls["auth_sample_stages"])
	authIndex, authCalls := 0, 0
	m.state.clock = func() (int64, error) {
		authCalls++
		if authIndex >= len(phases) {
			panic("unexpected auth clock call")
		}
		phase := phases[authIndex]
		authIndex++
		value := any(m.state.last)
		if options["now"] != nil {
			value = options["now"]
		}
		if v := httpObject(options, "auth_times")[phase]; v != nil {
			value = v
		}
		if values, ok := value.([]any); ok {
			value = values[0] // Repeated commit samples use the literal ordered stage occurrence.
			count := 0
			for _, prior := range phases[:authIndex-1] {
				if prior == phase {
					count++
				}
			}
			if count >= len(values) {
				count = len(values) - 1
			}
			value = values[count]
		}
		if value == "FAIL" {
			return 0, errors.New("synthetic clock failure")
		}
		return number(value), nil
	}
	draws := list(options, "draws")
	if draws == nil {
		draws = []string{"ascending", "all255"}
	}
	p.arrange(nil, draws)
	entropyBefore := p.count()
	body := &httpFixtureBody{material: []byte(asciiLiteral(spec["body_bytes"])), one: options["one_byte_reads"] == true, buffers: []int{}}
	if v, ok := options["reads"].([]any); ok {
		body.plan = v
	}
	ctx := &httpFixtureContext{Context: context.Background(), checks: httpStrings(calls["deadline_checks"]), cancel: field(options, "cancel_at", ""), cancelled: options["cancelled_initial"] == true}
	req := httpRequest(spec, body)
	if req != nil {
		req = req.WithContext(ctx)
	}
	writer := newHTTPFixtureWriter(field(options, "write", "full"))
	writer.failure = field(options, "deadline_failure", "")
	base := time.Unix(1000000, 0)
	transportCalls := 0
	cursor := int64(0)
	actionDone := false
	clock := &httpClock{now: func() time.Time {
		transportCalls++
		if transportCalls == 1 {
			if options["initial_transport_zero"] == true {
				return time.Time{}
			}
			return base
		}
		stage := ctx.current
		v := any(cursor)
		if n := httpObject(options, "transport_ns")[stage]; n != nil {
			v = n
		}
		if v == "ZERO" {
			return time.Time{}
		}
		cursor = number(v)
		if cursor >= 0 && cursor < int64(10*time.Second) && stage == "before_admit" && !actionDone {
			actionDone = true
			action := field(options, "before_admit_action", "")
			if action != "" {
				s := m.state
				s.mu.Lock()
				for i := range s.rows {
					r := &s.rows[i]
					if r.serial == s.serial {
						if action == "logout" {
							*r = row{}
						} else {
							s.serial++
							r.serial = s.serial
							r.token = transfer(s.epoch, r.channel, sessionDomain, publicPattern("zero"))
						}
						break
					}
				}
				s.mu.Unlock()
			}
		}
		return base.Add(time.Duration(cursor))
	}}
	if options["zero_handler"] == true {
		h = &HTTPHandler{}
	}
	var recovered any
	func() { defer func() { recovered = recover() }(); h.serve(writer, req, clock) }()
	abort, panicValue := "", ""
	if recovered == http.ErrAbortHandler {
		abort = "ErrAbortHandler"
	} else if recovered != nil {
		panicValue = fmt.Sprint(recovered)
	}
	httpEqual(t, "abort", abort, want["abort"])
	httpEqual(t, "panic", panicValue, want["panic"])
	if want["response"] == nil {
		if writer.status != 0 || len(writer.header) != 0 || writer.writes != 0 {
			t.Fatal("abort wrote a response")
		}
	} else {
		response := httpObject(want, "response")
		httpEqual(t, "status", writer.status, response["status"])
		headers := map[string]any{}
		for key, values := range writer.header {
			vv := []any{}
			for _, value := range values {
				vv = append(vv, asciiValues(value))
			}
			headers[key] = vv
		}
		httpEqual(t, "headers", headers, response["headers"])
		httpEqual(t, "body", asciiValues(string(writer.body)), response["body_bytes"])
	}
	for i, label := range writer.setters {
		duration := 5 * time.Second
		if label == "write+10s" {
			duration = 10 * time.Second
		}
		if !writer.deadlineTimes[i].Equal(base.Add(duration)) {
			t.Fatalf("actual %s deadline argument differs", label)
		}
	}
	for key, got := range map[string]any{"deadline_setters": writer.setters, "transport_clock_calls": transportCalls, "auth_clock_calls": authCalls, "entropy_calls": p.count() - entropyBefore, "body_read_calls": body.calls, "read_buffer_lengths": body.buffers, "body_close_calls": body.closes, "write_calls": writer.writes} {
		httpEqual(t, key, got, calls[key])
	}
	if want["write_result"] != nil {
		httpEqual(t, "write result", map[string]any{"count": writer.count, "error": writer.writeError, "panic": writer.writePanic}, want["write_result"])
	}
	httpEqual(t, "final state", httpSnapshot(m, p), want["state"])
	// Restore a stable private clock for later non-request script operations.
	p.arrange(m.state.last, nil)
	m.state.clock = p.clock
}

func TestHTTPLiteralConstructorsAndPrelogin(t *testing.T) {
	f := httpLiteralFixture(t)
	for _, v := range f["constructor_cases"].([]any) {
		c := v.(map[string]any)
		t.Run(c["id"].(string), func(t *testing.T) {
			input, want := httpObject(c, "input"), httpObject(c, "want")
			m, p, b, _ := httpFixture(t, map[string]any{"authority": ""})
			switch input["bootstrap"] {
			case "nil":
				b = nil
			case "zero":
				b = &Bootstrap{}
			case "nil-manager":
				b = &Bootstrap{value: &bootstrapValue{}}
			case "nil-state":
				b = &Bootstrap{value: &bootstrapValue{manager: &Manager{}}}
			}
			if existing := input["existing_binding"].(string); existing != "" {
				if _, err := NewHTTPHandler(b, existing); err != nil {
					t.Fatal(err)
				}
			}
			clock, entropy := 0, p.count()
			m.state.clock = func() (int64, error) { clock++; return 0, nil }
			h, err := NewHTTPHandler(b, input["authority"].(string))
			httpEqual(t, "error", errorName(err), want["error"])
			httpEqual(t, "nil handler", h == nil, want["handler_is_nil"])
			bound := ""
			if m.state.http != nil {
				bound = m.state.http.authority
			}
			httpEqual(t, "binding", bound, want["bound_authority"])
			httpEqual(t, "constructor clock", clock, want["clock_calls"])
			httpEqual(t, "constructor entropy", p.count()-entropy, want["entropy_calls"])
		})
	}
	for _, v := range f["prelogin_crypto_vectors"].([]any) {
		v := v.(map[string]any)
		t.Run(v["id"].(string), func(t *testing.T) {
			cookie, csrf := preloginValues(publicPattern(v["epoch_pattern"].(string)), number(v["issued_ns"]), publicPattern(v["nonce_pattern"].(string)))
			want := httpObject(v, "want")
			httpEqual(t, "cookie", asciiValues(cookie), want["cookie_bytes"])
			httpEqual(t, "csrf", asciiValues(csrf), want["csrf_bytes"])
			parsed, err := parsePrelogin(cookie)
			if err != nil || parsed.issued != number(v["issued_ns"]) {
				t.Fatal("prelogin round trip")
			}
			rawMAC := make([]int, 32)
			for i, value := range parsed.mac {
				rawMAC[i] = int(value)
			}
			httpEqual(t, "MAC", rawMAC, want["mac_bytes"])
		})
	}
}
func TestHTTPLiteralRequests(t *testing.T) {
	f := httpLiteralFixture(t)
	for _, v := range f["request_cases"].([]any) {
		c := v.(map[string]any)
		t.Run(c["id"].(string), func(t *testing.T) {
			input := httpObject(c, "input")
			m, p, _, h := httpFixture(t, httpObject(input, "fixture"))
			httpEqual(t, "before", httpSnapshot(m, p), c["before"])
			replayHTTPRequest(t, m, p, h, input, httpObject(c, "want"))
		})
	}
}

// Later regressions close review findings against the already frozen ASCII and
// exception-safe reservation obligations. They do not modify pre-Go literals.
func TestHTTPASCIIConnectionAndClockPanicRelease(t *testing.T) {
	if httpASCIIEqual("\u212Aeep-alive", "keep-alive") || !httpASCIIEqual("KeEp-AlIvE", "keep-alive") {
		t.Fatal("ASCII header folding")
	}
	for _, class := range []workClass{loginWork, authenticatedWork} {
		for _, public := range []bool{false, true} {
			if public && class != loginWork {
				continue
			}
			t.Run(fmt.Sprintf("%d/%t", class, public), func(t *testing.T) {
				m, _, _, h := httpFixture(t, map[string]any{})
				h.shared.clock.now = func() time.Time { return time.Unix(1000000, 0) }
				m.state.clock = func() (int64, error) { panic("synthetic clock panic") }
				func() {
					defer func() {
						if recover() == nil {
							t.Error("missing clock panic")
						}
					}()
					if public {
						raw := publicPattern("ascending")
						_, _ = m.Login(CLI, encodeHTTPToken(raw), nil)
					} else {
						path := "/auth/browser/login"
						if class == authenticatedWork {
							path = "/auth/cli/status"
						}
						h.ServeHTTP(newHTTPFixtureWriter("full"), httpPlainRequest(path, "GET"))
					}
				}()
				m.state.mu.Lock()
				defer m.state.mu.Unlock()
				if m.state.slots != 0 || m.state.http.authenticated != 0 {
					t.Fatal("panic leaked shared slot")
				}
			})
		}
	}
}
