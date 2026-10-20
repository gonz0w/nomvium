// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func FuzzHTTP(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("public malformed HTTP authentication input"))
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4097 {
			return
		}
		m, _, _, h := httpFixture(t, map[string]any{})
		var now int64
		draw := 0
		m.state.clock = func() (int64, error) { return now, nil }
		m.state.entropy = func(dst []byte) error {
			pattern := publicPattern([]string{"zero", "ascending", "all255"}[draw%3])
			draw++
			copy(dst, pattern[:])
			return nil
		}
		h.shared.clock.now = func() time.Time { return time.Unix(1000000, 0) }
		token := ""
		secret := encodeHTTPToken(publicPattern("ascending"))
		for index, v := range data {
			if index == 32 {
				break
			}
			now += int64(v) * 1000000
			path, method := "/auth/cli/status", "GET"
			body := ""
			switch v % 6 {
			case 0:
				path, method, body = "/auth/cli/login", "POST", `{"secret":"`+secret+`"}`
			case 1:
				if len(data) > 0 {
					body = string(data)
				}
				path, method = "/auth/cli/login", "POST"
			case 2:
				path = "/auth/browser/login"
			case 3:
				path, method, body = "/auth/cli/logout", "POST", "{}"
			case 4:
				path = "/auth/unknown"
			case 5:
				path = string(data[:min(len(data), 129)])
			}
			r := httpPlainRequest(path, method)
			b := &httpFixtureBody{material: []byte(body), buffers: []int{}}
			if method == "POST" {
				r.Body = b
				r.ContentLength = int64(len(body))
				r.Header.Set("Content-Length", strconv.Itoa(len(body)))
				r.Header.Set("Content-Type", "application/json")
			}
			if strings.HasPrefix(path, "/auth/cli/") && token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			if v&8 != 0 {
				r.Header["Connection"] = []string{string(data[:min(len(data), 4097)])}
			}
			w := newHTTPFixtureWriter("full")
			if v&16 != 0 {
				w.mode = "short"
			}
			h.ServeHTTP(w, r)
			if w.writes != 1 || b.closes != 0 || b.calls > 4097 || len(w.body) > 1024 {
				t.Fatal("handler exceeded fixed observable bound")
			}
			if w.status != 200 && strings.Contains(string(w.body), secret) {
				t.Fatal("fixed refusal echoed secret")
			}
			if path == "/auth/cli/login" && w.status == 200 && w.mode == "full" {
				for i := range m.state.rows {
					row := &m.state.rows[i]
					if row.serial == m.state.serial {
						token = encodeHTTPToken(row.token)
					}
				}
			}
			m.state.mu.Lock()
			slots, authenticated, budget := m.state.slots, m.state.http.authenticated, m.state.budget
			count := 0
			for i := range m.state.rows {
				if m.state.rows[i].serial != 0 {
					count++
				}
			}
			m.state.mu.Unlock()
			if slots != 0 || authenticated != 0 || budget < 0 || budget > 10 || count > 64 {
				t.Fatal("shared state bound/cleanup")
			}
			if w.status == http.StatusMethodNotAllowed && w.header.Get("Allow") == "" {
				t.Fatal("method refusal missing fixed Allow")
			}
		}
	})
}
