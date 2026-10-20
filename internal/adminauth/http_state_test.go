// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPLiteralStateScripts(t *testing.T) {
	f := httpLiteralFixture(t)
	for _, v := range f["state_scripts"].([]any) {
		script := v.(map[string]any)
		t.Run(script["id"].(string), func(t *testing.T) {
			m, p, b, h := httpFixture(t, httpObject(script, "fixture"))
			handles := map[string]*HTTPHandler{"h": h}
			cells := map[string]workHandle{}
			pending := map[string]*pendingLogin{}
			for index, v := range script["steps"].([]any) {
				step := v.(map[string]any)
				input, want := httpObject(step, "input"), httpObject(step, "want")
				op := input["op"].(string)
				id := field(input, "id", "")
				var err error
				result := map[string]any{"error": ""}
				switch op {
				case "request":
					replayHTTPRequest(t, m, p, handles[field(input, "handler", "h")], input, want)
					continue
				case "construct":
					var x *HTTPHandler
					x, err = NewHTTPHandler(b, input["authority"].(string))
					if err == nil {
						handles[id] = x
						result["same_manager_state"] = x.shared.owner == m.state
					}
				case "copy_handler":
					copy := *handles[input["source"].(string)]
					handles[id] = &copy
					result["same_manager_state"] = copy.shared.owner == m.state
				case "zero_handler":
					handles[id] = &HTTPHandler{}
				case "reserve", "reserve_many":
					count := 1
					if input["count"] != nil {
						count = int(number(input["count"]))
					}
					class := loginWork
					if input["class"] == "authenticated" {
						class = authenticatedWork
					}
					for i := 0; i < count; i++ {
						key := id
						if count != 1 {
							key += fmt.Sprint(i)
						}
						var held workHandle
						held, _, err = m.reserveHTTP(class)
						if err != nil {
							break
						}
						cells[key] = held
					}
					if err == nil {
						result["cells_held"] = count
					}
				case "copy_reservation":
					cells[id] = cells[input["source"].(string)]
					result["shared_guard_cell"] = cells[id].cell == cells[input["source"].(string)].cell
				case "release", "release_many":
					count := 1
					if input["count"] != nil {
						count = int(number(input["count"]))
					}
					released := 0
					for i := 0; i < count; i++ {
						key := id
						if count != 1 {
							key += fmt.Sprint(i)
						}
						c := cells[key]
						if c.cell != nil && c.cell.held.Load() {
							released++
						}
						c.release()
					}
					result["released"] = released
				case "begin_public_login":
					pending[id], err = m.begin(CLI, encodeHTTPToken(publicPattern("ascending")), nil)
					result["private_pending_is_nil"] = pending[id] == nil
				case "finish_public_login":
					p.arrange(nil, list(input, "draws"))
					before := p.count()
					var session *Session
					session, err = pending[id].finish()
					delete(pending, id)
					if err == nil {
						result["token_bytes"] = asciiValues(session.Token())
						result["csrf_bytes"] = asciiValues(session.CSRF())
						result["entropy_calls"] = p.count() - before
					}
				case "poison":
					m.state.mu.Lock()
					err = m.state.poison()
					m.state.mu.Unlock()
				default:
					t.Fatalf("unknown script op %s", op)
				}
				result["error"] = errorName(err)
				result["state"] = httpSnapshot(m, p)
				httpEqual(t, fmt.Sprintf("step %d %s", index, op), result, want)
			}
		})
	}
}

type httpGateBody struct {
	entered       chan<- struct{}
	release       <-chan struct{}
	reads, closes atomic.Int32
}

func (b *httpGateBody) Read([]byte) (int, error) {
	b.reads.Add(1)
	b.entered <- struct{}{}
	<-b.release
	return 0, nil
}
func (b *httpGateBody) Close() error { b.closes.Add(1); return nil }

type httpGateWriter struct {
	*httpFixtureWriter
	entered chan<- struct{}
	release <-chan struct{}
}

func (w *httpGateWriter) Write(data []byte) (int, error) {
	w.entered <- struct{}{}
	<-w.release
	return w.httpFixtureWriter.Write(data)
}

func httpAwait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("owned HTTP fixture event timeout")
	}
}
func httpPlainRequest(path, method string) *http.Request {
	return &http.Request{Host: "127.0.0.1:8080", Method: method, URL: &url.URL{Path: path}, RequestURI: path, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
}

func TestHTTPPublicSharedPrebodyConcurrency(t *testing.T) {
	for _, class := range []workClass{loginWork, authenticatedWork} {
		t.Run(fmt.Sprint(class), func(t *testing.T) {
			m, p, b, h := httpFixture(t, map[string]any{})
			other, err := NewHTTPHandler(b, "127.0.0.1:8080")
			if err != nil {
				t.Fatal(err)
			}
			copy := *other
			// Providers are private and constant. Each callback must stay serialized; a
			// sticky overlap flag cannot lose a larger overlap through a racy max store.
			var activeClock, activeEntropy atomic.Int32
			var overlap atomic.Bool
			m.state.clock = func() (int64, error) {
				if activeClock.Add(1) != 1 {
					overlap.Store(true)
				}
				defer activeClock.Add(-1)
				return 0, nil
			}
			m.state.entropy = func(dst []byte) error {
				if activeEntropy.Add(1) != 1 {
					overlap.Store(true)
				}
				defer activeEntropy.Add(-1)
				return p.entropy(dst)
			}
			h.shared.clock.now = func() time.Time { return time.Unix(1000000, 0) }
			cap := 2
			if class == authenticatedWork {
				cap = 16
			}
			entered, release := make(chan struct{}, cap), make(chan struct{})
			var once sync.Once
			var wg sync.WaitGroup
			// Register release + one bounded shared join before any worker can block.
			joined := make(chan struct{})
			var joinOnce sync.Once
			join := func() bool {
				joinOnce.Do(func() { go func() { wg.Wait(); close(joined) }() })
				select {
				case <-joined:
					return true
				case <-time.After(4 * time.Second):
					return false
				}
			}
			t.Cleanup(func() {
				once.Do(func() { close(release) })
				if !join() {
					t.Error("owned HTTP workers did not join")
				}
			})
			bodies := []*httpGateBody{}
			writers := []*httpFixtureWriter{}
			for i := 0; i < cap; i++ {
				handler := h
				if i%2 != 0 {
					handler = &copy
				}
				writer := newHTTPFixtureWriter("full")
				writers = append(writers, writer)
				var request *http.Request
				var target http.ResponseWriter = writer
				if class == loginWork {
					path, ctype := "/auth/cli/login", "application/json"
					if i%2 != 0 {
						path, ctype = "/auth/browser/login", "application/x-www-form-urlencoded"
					}
					request = httpPlainRequest(path, "POST")
					request.ContentLength = 1
					request.Header.Set("Content-Length", "1")
					request.Header.Set("Content-Type", ctype)
					if i%2 != 0 {
						request.Header.Set("Origin", "http://127.0.0.1:8080")
					}
					body := &httpGateBody{entered: entered, release: release}
					bodies = append(bodies, body)
					request.Body = body
				} else {
					request = httpPlainRequest("/auth/cli/status", "GET")
					target = &httpGateWriter{writer, entered, release}
				}
				wg.Add(1)
				go func() { defer wg.Done(); handler.ServeHTTP(target, request) }()
			}
			for i := 0; i < cap; i++ {
				httpAwait(t, entered)
			}
			refused := newHTTPFixtureWriter("full")
			body := &httpFixtureBody{material: []byte("x"), buffers: []int{}}
			request := httpPlainRequest("/auth/cli/status", "GET")
			if class == loginWork {
				request = httpPlainRequest("/auth/cli/login", "POST")
				request.ContentLength = 1
				request.Header.Set("Content-Length", "1")
				request.Header.Set("Content-Type", "application/json")
				request.Body = body
			}
			copy.ServeHTTP(refused, request)
			if refused.status != 503 || body.calls != 0 {
				t.Fatal("shared capacity did not refuse before body")
			}
			m.state.mu.Lock()
			held := m.state.slots
			if class == authenticatedWork {
				held = m.state.http.authenticated
			}
			m.state.mu.Unlock()
			if held != cap {
				t.Fatal("handlers did not share one capacity")
			}
			// The HTTP login slots are also the public core Login slots, before entropy.
			if class == loginWork {
				if _, err := m.Login(CLI, encodeHTTPToken(publicPattern("ascending")), nil); err != ErrBusy {
					t.Fatal("public core bypassed HTTP slots")
				}
			}
			once.Do(func() { close(release) })
			if !join() {
				t.Fatal("owned HTTP workers did not join after release")
			}
			if overlap.Load() {
				t.Fatal("private providers overlapped")
			}
			m.state.mu.Lock()
			if m.state.slots != 0 || m.state.http.authenticated != 0 {
				t.Error("shared slots leaked")
			}
			m.state.mu.Unlock()
			for _, body := range bodies {
				if body.reads.Load() != 1 || body.closes.Load() != 0 {
					t.Error("blocked body read/close bounds")
				}
			}
			for _, writer := range writers {
				if writer.writes != 1 {
					t.Error("owned response count")
				}
			}
		})
	}
}

func TestHTTPConnectionKelvinRefusedBeforeRead(t *testing.T) {
	_, _, _, h := httpFixture(t, map[string]any{})
	h.shared.clock.now = func() time.Time { return time.Unix(1000000, 0) }
	r := httpPlainRequest("/auth/cli/login", "POST")
	body := &httpFixtureBody{material: []byte("x"), buffers: []int{}}
	r.Body = body
	r.ContentLength = 1
	r.Header.Set("Content-Length", "1")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Connection", "\u212Aeep-alive")
	w := newHTTPFixtureWriter("full")
	h.ServeHTTP(w, r)
	if w.status != 400 || body.calls != 0 || body.closes != 0 || !strings.Contains(string(w.body), "bad_request") {
		t.Fatal("Unicode Connection admitted")
	}
}
