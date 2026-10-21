// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"html/template"
	"net/http"
	"strconv"
)

const loginHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium sign in</title></head><body><main><h1>Sign in</h1><form method="post" action="/auth/browser/login"><label for="secret">Administrator secret</label><input id="secret" name="secret" type="password" maxlength="43" autocomplete="current-password" required><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign in</button></form></main></body></html>` + "\n"
const sessionHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium session</title></head><body><main><h1>Administrator session</h1><p>Signed in as <strong>{{.Principal}}</strong>.</p><form method="post" action="/auth/browser/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign out</button></form></main></body></html>` + "\n"
const signedOutHTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium signed out</title></head><body><main><h1>Signed out</h1><p><a href="/auth/browser/login">Sign in</a></p></main></body></html>` + "\n"

var loginTemplate = template.Must(template.New("login").Parse(loginHTML))
var sessionTemplate = template.Must(template.New("session").Parse(sessionHTML))

type httpResponse struct {
	status  int
	headers http.Header
	body    []byte
	limit   int // Trusted route-selected cap; zero retains the auth-only 1024 cap.
}

func httpCookie(name, value string, clearCookie bool) string {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if clearCookie {
		c.MaxAge = -1
	}
	return c.String()
}

func responseHTTP(status int, body []byte, html bool, cookies []string, allow string) httpResponse {
	h := make(http.Header)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	kind := "application/json; charset=utf-8"
	if html {
		kind = "text/html; charset=utf-8"
	}
	h.Set("Content-Type", kind)
	h.Set("Connection", "close")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	for _, cookie := range cookies {
		h.Add("Set-Cookie", cookie)
	}
	if allow != "" {
		h.Set("Allow", allow)
	}
	return httpResponse{status: status, headers: h, body: body}
}

func errorHTTP(status int, cookies []string, allow string) httpResponse {
	var code string
	switch status {
	case 400:
		code = "bad_request"
	case 401:
		code = "unauthenticated"
	case 403:
		code = "forbidden"
	case 404:
		code = "not_found"
	case 405:
		code = "method_not_allowed"
	case 409:
		code = "stale_state"
	case 429:
		code = "throttled"
	default:
		status = 503
		code = "unavailable"
	}
	if status != 400 && status != 401 {
		cookies = nil
	}
	if status != 405 {
		allow = ""
	}
	return responseHTTP(status, []byte(`{"error":"`+code+`"}`+"\n"), false, cookies, allow)
}

func statusHTTP(err error) int {
	switch err {
	case nil:
		return 0
	case ErrInput:
		return 400
	case ErrUnauthenticated:
		return 401
	case ErrThrottled:
		return 429
	default:
		return 503
	}
}

func renderHTTP(page *template.Template, principal, csrf string, cookies []string) (httpResponse, int) {
	// Inputs are the fixed configured identifier and canonical fixed-width CSRF.
	if !identifier(principal) || len(csrf) != 43 {
		return httpResponse{}, 503
	}
	var out bytes.Buffer
	if err := page.Execute(&out, struct{ Principal, CSRF string }{principal, csrf}); err != nil || out.Len() > 1024 {
		return httpResponse{}, 503
	}
	return responseHTTP(200, out.Bytes(), true, cookies, ""), 0
}

func (r httpResponse) bounded() bool {
	limit := r.limit
	if limit == 0 {
		limit = 1024
	}
	if len(r.body) > limit {
		return false
	}
	size := 0
	for key, values := range r.headers {
		for _, value := range values {
			size += len(key) + len(value) + 4
			if size > 4096 {
				return false
			}
		}
	}
	return true
}

func (r httpResponse) write(w http.ResponseWriter) bool {
	// Prepared cookies/body remain private until the caller's final barrier.
	for key, values := range r.headers {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(r.status)
	n, err := w.Write(r.body)
	return err == nil && n == len(r.body)
}
