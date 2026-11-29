// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	sessionCookie  = "nomvium_session"
	preloginCookie = "nomvium_prelogin"
)

type httpOperation uint8

const (
	loginPage httpOperation = iota + 1
	loginRequest
	statusRequest
	logoutRequest
	recordCurrent
	recordReview
)

type httpEnvelope struct {
	channel    Channel
	operation  httpOperation
	session    string
	hasSession bool
	prelogin   *preloginToken
	allow      string
}

func httpAuthority(value string) bool {
	var port string
	if strings.HasPrefix(value, "127.0.0.1:") {
		port = value[len("127.0.0.1:"):]
	} else if strings.HasPrefix(value, "[::1]:") {
		port = value[len("[::1]:"):]
	} else {
		return false
	}
	if len(port) < 1 || len(port) > 5 || port[0] == '0' {
		return false
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n <= 65535
}

func httpFieldName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+.^_`|~-", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func httpFields(header http.Header) (map[string][]string, int) {
	if len(header) > 64 {
		return nil, 400
	}
	result := make(map[string][]string, len(header))
	total, size := 0, 0
	for key, values := range header {
		if !httpFieldName(key) || len(values) == 0 {
			return nil, 400
		}
		lower := strings.ToLower(key)
		for _, value := range values {
			total++
			if total > 64 || len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
				return nil, 400
			}
			size += len(key) + len(value) + 4
			if size > 16384 {
				return nil, 400
			}
			result[lower] = append(result[lower], value)
		}
	}
	for _, key := range []string{"authorization", "cookie", "origin", "content-type", "content-length", "hx-request", "x-csrf-token"} {
		if len(result[key]) > 1 {
			return nil, 400
		}
	}
	if _, present := result["host"]; present {
		return nil, 400
	}
	return result, 0
}

func httpPath(r *http.Request) bool {
	if r.ProtoMajor != 1 || (r.ProtoMinor != 0 && r.ProtoMinor != 1) || r.TLS != nil || r.URL == nil {
		return false
	}
	u := r.URL
	if u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	p := u.Path
	if len(p) < 1 || len(p) > 128 || p[0] != '/' || strings.Contains(p, "//") || strings.ContainsAny(p, "%\\?#") || r.RequestURI != p {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return len(r.TransferEncoding) == 0 && len(r.Trailer) == 0
}

func httpRoute(path, method string) (httpEnvelope, int) {
	var e httpEnvelope
	var allow string
	switch path {
	case "/auth/browser/login":
		e.channel = Browser
		allow = "GET, POST"
		if method == "GET" {
			e.operation = loginPage
		} else if method == "POST" {
			e.operation = loginRequest
		}
	case "/auth/browser/status":
		e.channel = Browser
		allow = "GET"
		if method == "GET" {
			e.operation = statusRequest
		}
	case "/auth/browser/logout":
		e.channel = Browser
		allow = "POST"
		if method == "POST" {
			e.operation = logoutRequest
		}
	case "/auth/cli/login":
		e.channel = CLI
		allow = "POST"
		if method == "POST" {
			e.operation = loginRequest
		}
	case "/auth/cli/status":
		e.channel = CLI
		allow = "GET"
		if method == "GET" {
			e.operation = statusRequest
		}
	case "/auth/cli/logout":
		e.channel = CLI
		allow = "POST"
		if method == "POST" {
			e.operation = logoutRequest
		}
	case "/records/browser/current", "/records/cli/current":
		e.channel = CLI
		if path == "/records/browser/current" {
			e.channel = Browser
		}
		allow = "GET"
		if method == "GET" {
			e.operation = recordCurrent
		}
	case "/records/browser/review", "/records/cli/review":
		e.channel = CLI
		if path == "/records/browser/review" {
			e.channel = Browser
		}
		allow = "POST"
		if method == "POST" {
			e.operation = recordReview
		}
	default:
		return e, 404
	}
	if e.operation == 0 {
		e.allow = allow
		return e, 405
	}
	return e, 0
}

func (h *httpShared) envelope(r *http.Request) (httpEnvelope, int) {
	var empty httpEnvelope
	if r == nil {
		return empty, 400
	}
	fields, status := httpFields(r.Header)
	if status != 0 {
		return empty, status
	}
	if r.Host != h.authority {
		return empty, 403
	}
	for key := range fields {
		if key == "forwarded" || strings.HasPrefix(key, "x-forwarded-") || key == "x-real-ip" {
			return empty, 403
		}
	}
	if !httpPath(r) {
		return empty, 400
	}
	for _, key := range []string{"transfer-encoding", "trailer", "expect", "upgrade"} {
		if _, ok := fields[key]; ok {
			return empty, 400
		}
	}
	if values, ok := fields["connection"]; ok {
		if len(values) != 1 || (!httpASCIIEqual(values[0], "close") && !httpASCIIEqual(values[0], "keep-alive")) {
			return empty, 400
		}
	}
	e, status := httpRoute(r.URL.Path, r.Method)
	if status != 0 {
		return e, status
	}
	_, authorization := fields["authorization"]
	_, cookies := fields["cookie"]
	_, origin := fields["origin"]
	_, csrf := fields["x-csrf-token"]
	if csrf || e.channel == Browser && authorization || e.channel == CLI && (cookies || origin) {
		return e, 403
	}
	one := func(key string) string {
		if v := fields[key]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	if e.channel == Browser && ((r.Method == "POST" && one("origin") != "http://"+h.authority) || (origin && one("origin") != "http://"+h.authority)) {
		return e, 403
	}
	if _, ok := fields["hx-request"]; ok && one("hx-request") != "true" {
		return e, 400
	}
	_, contentType := fields["content-type"]
	_, length := fields["content-length"]
	if r.Method == "GET" {
		if r.ContentLength != 0 || contentType || r.Body != nil && r.Body != http.NoBody || length && one("content-length") != "0" {
			return e, 400
		}
	} else {
		expected := "application/json"
		if e.channel == Browser {
			expected = "application/x-www-form-urlencoded"
		}
		raw := one("content-length")
		limit := httpBodyLimit(e)
		if !length || len(raw) < 1 || len(raw) > len(strconv.Itoa(limit)) || raw[0] < '1' || raw[0] > '9' || !httpDigits(raw) || r.ContentLength < 1 || r.ContentLength > int64(limit) || one("content-type") != expected || r.Body == nil || r.Body == http.NoBody {
			return e, 400
		}
		count, _ := strconv.ParseInt(raw, 10, 64)
		if count > int64(limit) || count != r.ContentLength {
			return e, 400
		}
	}
	if e.channel == Browser && cookies {
		parts := strings.SplitN(one("cookie"), "; ", 3)
		if len(parts) > 2 {
			return e, 400
		}
		for _, part := range parts {
			name, value, ok := strings.Cut(part, "=")
			if !ok {
				return e, 400
			}
			switch name {
			case sessionCookie:
				if e.hasSession {
					return e, 400
				}
				if _, err := decode(value); err != nil {
					return e, 400
				}
				e.session = value
				e.hasSession = true
			case preloginCookie:
				if e.prelogin != nil {
					return e, 400
				}
				parsed, err := parsePrelogin(value)
				if err != nil {
					return e, 400
				}
				e.prelogin = &parsed
			default:
				return e, 400
			}
		}
	}
	if e.channel == CLI && authorization {
		value, ok := strings.CutPrefix(one("authorization"), "Bearer ")
		if !ok {
			return e, 400
		}
		if _, err := decode(value); err != nil {
			return e, 400
		}
		e.session = value
		e.hasSession = true
	}
	return e, 0
}

func httpDigits(value string) bool {
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func readHTTPBody(r *http.Request, t *httpTiming) ([]byte, int) {
	return readHTTPBodyLimit(r, t, 4096)
}

func httpBodyLimit(e httpEnvelope) int {
	if e.operation == recordReview {
		if e.channel == Browser {
			return 200704
		}
		return 66560
	}
	return 4096
}

func readHTTPBodyLimit(r *http.Request, t *httpTiming, limit int) ([]byte, int) {
	data := make([]byte, limit+1)
	used := 0
	for range limit + 1 {
		if !t.check(r) {
			return nil, 503
		}
		n, err := r.Body.Read(data[used:])
		if n < 0 || n > len(data)-used {
			return nil, 503
		}
		if err != nil && err != io.EOF {
			return nil, 503
		}
		used += n
		if used > limit || int64(used) > r.ContentLength {
			return nil, 400
		}
		if err == io.EOF {
			if int64(used) != r.ContentLength {
				return nil, 400
			}
			return data[:used], 0
		}
		if n == 0 {
			return nil, 503
		}
	}
	return nil, 503
}

func httpSecret(value string) bool {
	if len(value) > 43 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func parseHTTPBody(e httpEnvelope, data []byte) (string, string, int) {
	text := string(data)
	if e.channel == Browser {
		if e.operation == logoutRequest {
			value, ok := strings.CutPrefix(text, "csrf=")
			if !ok {
				return "", "", 400
			}
			if _, err := decode(value); err != nil {
				return "", "", 400
			}
			return "", value, 0
		}
		rest, ok := strings.CutPrefix(text, "secret=")
		if !ok {
			return "", "", 400
		}
		secret, csrf, ok := strings.Cut(rest, "&csrf=")
		if !ok || !httpSecret(secret) {
			return "", "", 400
		}
		if _, err := decode(csrf); err != nil {
			return "", "", 400
		}
		return secret, csrf, 0
	}
	text = strings.TrimSuffix(text, "\n")
	if e.operation == logoutRequest {
		if text != "{}" {
			return "", "", 400
		}
		return "", "", 0
	}
	value, ok := strings.CutPrefix(text, `{"secret":"`)
	if !ok {
		return "", "", 400
	}
	value, ok = strings.CutSuffix(value, `"}`)
	if !ok || !httpSecret(value) {
		return "", "", 400
	}
	return value, "", 0
}

// HTTP field matching here folds ASCII bytes only; Unicode case folding would
// accept values outside the fixed wire grammar.
func httpASCIIEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		c := a[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != b[i] {
			return false
		}
	}
	return true
}
