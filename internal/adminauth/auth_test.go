// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Every valid instance in these tests uses public deterministic private seams.
// No fixture calls the production entropy provider or provisions a credential.
type fixtureProvider struct {
	mu    sync.Mutex
	now   any
	draws []string
	calls int
}

func number(v any) int64 {
	switch v := v.(type) {
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			panic(err)
		}
		return n
	case int64:
		return v
	case int:
		return int64(v)
	default:
		panic("invalid private fixture time")
	}
}

func publicPattern(name string) [32]byte {
	var out [32]byte
	switch name {
	case "zero":
	case "ascending":
		for i := range out {
			out[i] = byte(i)
		}
	case "all255":
		for i := range out {
			out[i] = 255
		}
	default:
		if !strings.HasPrefix(name, "repeat:") {
			panic("unknown public pattern")
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(name, "repeat:"), 10, 8)
		if err != nil {
			panic(err)
		}
		for i := range out {
			out[i] = byte(n)
		}
	}
	return out
}

func (p *fixtureProvider) clock() (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.now == "error" {
		return 0, errors.New("synthetic clock failure")
	}
	return number(p.now), nil
}

func (p *fixtureProvider) entropy(dst []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if len(p.draws) == 0 {
		return errors.New("synthetic entropy exhaustion")
	}
	next := p.draws[0]
	p.draws = p.draws[1:]
	if next == "FAIL" {
		return errors.New("synthetic entropy failure")
	}
	pattern := publicPattern(next)
	copy(dst, pattern[:])
	return nil
}

func (p *fixtureProvider) arrange(now any, draws []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if now != nil {
		p.now = now
	}
	if draws != nil {
		p.draws = append([]string(nil), draws...)
	}
}

func (p *fixtureProvider) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.calls }

func errorName(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrInput):
		return "ErrInput"
	case errors.Is(err, ErrUnauthenticated):
		return "ErrUnauthenticated"
	case errors.Is(err, ErrThrottled):
		return "ErrThrottled"
	case errors.Is(err, ErrBusy):
		return "ErrBusy"
	case errors.Is(err, ErrUnavailable):
		return "ErrUnavailable"
	default:
		return "unexpected error"
	}
}

func asciiValues(value string) []int {
	out := make([]int, len(value))
	for i := range value {
		out[i] = int(value[i])
	}
	return out
}

func field(step map[string]any, key, fallback string) string {
	if v, exists := step[key]; exists {
		return v.(string)
	}
	return fallback
}

func list(step map[string]any, key string) []string {
	v, exists := step[key]
	if !exists {
		return nil
	}
	out := []string{}
	for _, item := range v.([]any) {
		out = append(out, item.(string))
	}
	return out
}

func asciiLiteral(v any) string {
	if v == nil {
		return ""
	}
	var b strings.Builder
	for _, n := range v.([]any) {
		i := number(n)
		if i < 0 || i > 255 {
			panic("invalid literal byte")
		}
		b.WriteByte(byte(i))
	}
	return b.String()
}

func literalOrSession(v any, purpose string, sessions map[string]*Session) string {
	if ref, ok := v.(map[string]any); ok {
		s := sessions[ref["session"].(string)]
		if purpose == "token" {
			return s.Token()
		}
		return s.CSRF()
	}
	return asciiLiteral(v)
}

func logicalState(m *Manager, p *fixtureProvider) map[string]any {
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for i := range s.rows {
		if s.live(&s.rows[i]) {
			count++
		}
	}
	return map[string]any{"poisoned": s.poisoned, "clock_ns": s.last, "budget": s.budget, "refill_reference_ns": s.reference, "last_serial": s.serial, "login_slots_held": s.slots, "private_entropy_draws_including_epoch": p.count(), "live_rows": count}
}

func literalDigest(value string) [32]byte {
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != 32 {
		panic("bad literal digest")
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func independentFixture(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]any
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	if fixture["schema"] != "nomvium-adminauth-independent-v2" {
		t.Fatal("wrong independent schema")
	}
	return fixture
}

func TestIndependentLiteralVectors(t *testing.T) {
	f := independentFixture(t)
	verifiers := map[string][32]byte{}
	for _, item := range f["verifier_vectors"].([]any) {
		v := item.(map[string]any)
		raw := publicPattern(v["id"].(string))
		expected := literalDigest(v["verifier_hex"].(string))
		if digest(raw) != expected {
			t.Fatalf("verifier %s", v["id"])
		}
		decoded, err := decode(v["encoded"].(string))
		if err != nil || decoded != raw {
			t.Fatal("canonical verifier input")
		}
		verifiers[v["id"].(string)] = expected
	}
	for i, item := range f["derivation_vectors"].([]any) {
		v := item.(map[string]any)
		epoch := publicPattern(v["epoch_pattern"].(string))
		channel := Channel(number(v["channel"]))
		token := transfer(epoch, channel, sessionDomain, publicPattern(v["session_raw_pattern"].(string)))
		csrf := transfer(epoch, channel, csrfDomain, publicPattern(v["csrf_raw_pattern"].(string)))
		if token != literalDigest(v["session_hmac_hex"].(string)) || csrf != literalDigest(v["csrf_hmac_hex"].(string)) {
			t.Fatalf("derivation digest %d", i)
		}
		if base64.RawURLEncoding.EncodeToString(token[:]) != asciiLiteral(v["token"]) || base64.RawURLEncoding.EncodeToString(csrf[:]) != asciiLiteral(v["csrf"]) {
			t.Fatalf("derivation bytes %d", i)
		}
	}
	for _, item := range f["cases"].([]any) {
		c := item.(map[string]any)
		t.Run(c["id"].(string), func(t *testing.T) {
			managers := map[string]*Manager{}
			providers := map[*state]*fixtureProvider{}
			sessions := map[string]*Session{}
			contexts := map[string]*Context{}
			pending := map[string]*pendingLogin{}
			for index, item := range c["steps"].([]any) {
				step := item.(map[string]any)
				op := step["op"].(string)
				key := field(step, "manager", "m")
				m := managers[key]
				var err error
				result := map[string]any{"error": ""}
				if m != nil && m.state != nil {
					providers[m.state].arrange(step["now"], list(step, "draws"))
				}
				switch op {
				case "new":
					now := step["now"]
					if now == nil {
						now = int64(0)
					}
					p := &fixtureProvider{now: now, draws: []string{field(step, "epoch", "zero")}}
					d := verifiers[field(step, "secret_pattern", "ascending")]
					if value, ok := step["verifier_hex"]; ok {
						d = literalDigest(value.(string))
					}
					clock := p.clock
					if deps, ok := step["dependencies"]; ok && !deps.(bool) {
						clock = nil
					}
					m, err = newManager(field(step, "principal", "admin"), d, clock, p.entropy)
					if err == nil {
						managers[key] = m
						providers[m.state] = p
					}
					result["result_is_nil"] = m == nil
				case "zero_manager":
					m = &Manager{}
					managers[key] = m
				case "alias_manager":
					copy := *managers[step["source"].(string)]
					m = &copy
					managers[key] = m
				case "copy_context":
					copy := *contexts[step["context"].(string)]
					contexts[step["id"].(string)] = &copy
				case "accessors":
					s := sessions[field(step, "session", "")]
					ctx := contexts[field(step, "context", "")]
					result["token"] = asciiValues(s.Token())
					result["csrf"] = asciiValues(s.CSRF())
					result["principal"] = ctx.Principal()
				case "set_serial":
					n, e := strconv.ParseUint(string(step["serial"].(json.Number)), 10, 64)
					if e != nil {
						t.Fatal(e)
					}
					m.state.mu.Lock()
					m.state.serial = n
					m.state.mu.Unlock()
				case "login", "begin_login", "finish_login":
					var s *Session
					var p *fixtureProvider
					before := 0
					if m != nil && m.state != nil {
						p = providers[m.state]
						before = p.count()
					}
					if op == "finish_login" {
						ticket := pending[step["pending"].(string)]
						s, err = ticket.finish()
						delete(pending, step["pending"].(string))
					} else {
						raw := publicPattern(field(step, "secret_pattern", "ascending"))
						secret := base64.RawURLEncoding.EncodeToString(raw[:])
						if value, ok := step["secret"]; ok {
							secret = value.(string)
						}
						prior := contexts[field(step, "previous", "")]
						channel := Browser
						if v, ok := step["channel"]; ok {
							channel = Channel(number(v))
						}
						if op == "begin_login" {
							var ticket *pendingLogin
							ticket, err = m.begin(channel, secret, prior)
							if err == nil {
								pending[step["id"].(string)] = ticket
							}
						} else {
							s, err = m.Login(channel, secret, prior)
						}
					}
					if op != "begin_login" {
						result["result_is_nil"] = s == nil
						if err == nil {
							id := step["id"].(string)
							sessions[id] = s
							contexts[id] = s.Context()
							result["token"] = asciiValues(s.Token())
							result["csrf"] = asciiValues(s.CSRF())
							result["principal"] = s.Context().Principal()
							result["entropy_draws"] = p.count() - before
						}
					}
				case "lookup":
					channel := Browser
					if v, ok := step["channel"]; ok {
						channel = Channel(number(v))
					}
					var ctx *Context
					ctx, err = m.Lookup(channel, literalOrSession(step["token"], "token", sessions))
					result["result_is_nil"] = ctx == nil
					if err == nil {
						contexts[step["id"].(string)] = ctx
						result["principal"] = ctx.Principal()
					}
				case "csrf":
					err = m.CheckCSRF(contexts[field(step, "context", "")], literalOrSession(step["csrf"], "csrf", sessions))
				case "admit":
					success, _ := step["successful"].(bool)
					err = m.Admit(contexts[field(step, "context", "")], success)
				case "logout":
					err = m.Logout(contexts[field(step, "context", "")])
				default:
					t.Fatalf("unknown fixture operation %s", op)
				}
				result["error"] = errorName(err)
				if m != nil && m.state != nil {
					result["state"] = logicalState(m, providers[m.state])
				}
				got, _ := json.Marshal(result)
				want, _ := json.Marshal(step["want"])
				if !bytes.Equal(got, want) {
					t.Fatalf("step%d %s\ngot %s\nwant%s", index, op, got, want)
				}
			}
		})
	}
}

func awaitFixture(t *testing.T, event <-chan struct{}, description string) bool {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-event:
		return true
	case <-timer.C:
		t.Error("bounded fixture wait expired:", description)
		return false
	}
}

func TestPrivateSeamConcurrencyAndCopies(t *testing.T) {
	// Only public deterministic bytes; the seam is itself safe even if the core
	// regresses. Sticky overlap flags cannot lose a larger concurrent observation.
	var now atomic.Int64
	var active, calls, clockCalls atomic.Int32
	var entropyOverlap atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	secondAdmitted := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	entropy := func(dst []byte) error {
		if active.Add(1) != 1 {
			entropyOverlap.Store(true)
		}
		defer active.Add(-1)
		call := calls.Add(1)
		if call == 2 {
			close(entered)
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case <-release:
			case <-timer.C:
				return errors.New("bounded synthetic entropy wait expired")
			}
		}
		for i := range dst {
			dst[i] = byte(call)
		}
		return nil
	}
	raw := publicPattern("ascending")
	d := literalDigest("dd71ad913172606bd805aa4c4b55ee8e268dcce4ed47b6624be7e5ce938d9666")
	m, err := newManager("admin", d, func() (int64, error) {
		if clockCalls.Add(1) == 3 {
			close(secondAdmitted)
		}
		return now.Load(), nil
	}, entropy)
	if err != nil {
		t.Fatal(err)
	}
	copy := *m
	encoded := base64.RawURLEncoding.EncodeToString(raw[:])
	results := make(chan *Session, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	join := func() bool {
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		return awaitFixture(t, done, "all owned fixture goroutines joined")
	}
	// Registered before launching any deliberately blocked worker. Every failure
	// path releases the finite seam and attempts a bounded verified join.
	t.Cleanup(func() { unblock(); join() })
	launch := func(handle *Manager) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			session, e := handle.Login(Browser, encoded, nil)
			results <- session
			errs <- e
		}()
	}
	launch(m)
	if !awaitFixture(t, entered, "first public Login at entropy seam") {
		return
	}
	launch(&copy)
	if !awaitFixture(t, secondAdmitted, "second public Login admitted") {
		return
	}
	if _, e := m.Login(Browser, encoded, nil); e != ErrBusy {
		t.Fatal("copied handles split login slots")
	}
	unblock()
	if !join() {
		return
	}
	close(results)
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	if entropyOverlap.Load() {
		t.Fatal("concurrent entropy provider access")
	}
	for other := range results {
		value := *other
		ctx := other.Context()
		copiedContext := *ctx
		ctx.serial = 0
		if value.Token() != other.Token() || copiedContext.Principal() != "admin" {
			t.Fatal("detached session/context")
		}
		if e := copy.Logout(&copiedContext); e != nil {
			t.Fatal(e)
		}
		if e := m.Admit(other.Context(), true); e != ErrUnauthenticated {
			t.Fatal("copied context resurrected row")
		}
	}
	var sampleActive atomic.Int32
	var clockOverlap atomic.Bool
	m.state.mu.Lock()
	m.state.clock = func() (int64, error) {
		if sampleActive.Add(1) != 1 {
			clockOverlap.Store(true)
		}
		defer sampleActive.Add(-1)
		return now.Add(1), nil
	}
	m.state.mu.Unlock()
	refusals := make(chan error, 32)
	var empty Context
	for range 32 {
		wg.Add(1)
		go func() { defer wg.Done(); refusals <- copy.Admit(&empty, true) }()
	}
	if !join() {
		return
	}
	close(refusals)
	for e := range refusals {
		if e != ErrUnauthenticated {
			t.Fatal("unexpected concurrent refusal", e)
		}
	}
	if clockOverlap.Load() {
		t.Fatal("clock sampled outside state serialization")
	}
}

func TestProductionInvalidConstructionAndZeroHandles(t *testing.T) {
	// These New calls reject configuration before the default entropy provider.
	if m, e := New("", [32]byte{}); m != nil || e != ErrInput {
		t.Fatal("invalid production config")
	}
	if m, e := New("admin", [32]byte{}); m != nil || e != ErrInput {
		t.Fatal("unset verifier")
	}
	var zero Manager
	var nilManager *Manager
	for _, m := range []*Manager{&zero, nilManager} {
		if s, e := m.Login(Browser, "", nil); s != nil || e != ErrInput {
			t.Fatal("zero login")
		}
		if c, e := m.Lookup(Browser, ""); c != nil || e != ErrInput {
			t.Fatal("zero lookup")
		}
		if m.CheckCSRF(nil, "") != ErrInput || m.Admit(nil, true) != ErrInput || m.Logout(nil) != ErrInput {
			t.Fatal("zero operation")
		}
	}
	var s *Session
	var c *Context
	if s.Token() != "" || s.CSRF() != "" || s.Context() != nil || c.Principal() != "" {
		t.Fatal("nil accessors")
	}
}

func ExampleContext_Principal() {
	// A zero context cannot supply an authenticated or native identity.
	var c Context
	fmt.Println(c.Principal() == "")
	// Output: true
}
