// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// HTTPHandler supplies only the A-HTTP authentication protocol, not a listener,
// publication owner, current record catalog or native capability.
type HTTPHandler struct {
	shared      *httpShared
	recordOwner *RecordOwner
}
type httpShared struct {
	owner     *state
	manager   *Manager
	authority string
	clock     httpClock
}

// This is transport-deadline time only. Authentication always uses state.sample.
type httpClock struct {
	mu  sync.Mutex
	now func() time.Time
}

var fallbackHTTPClock = httpClock{now: time.Now}

func (c *httpClock) sample() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now == nil {
		return time.Time{}
	}
	return c.now()
}

// NewHTTPHandler binds one trusted numeric loopback authority to the Bootstrap's
// existing Manager. Repeated construction never resets its epoch or budgets.
func NewHTTPHandler(bootstrap *Bootstrap, authority string) (*HTTPHandler, error) {
	manager := bootstrap.Authentication()
	if manager == nil || manager.state == nil || !httpAuthority(authority) {
		return nil, ErrInput
	}
	s := manager.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.http == nil {
		s.http = &httpShared{owner: s, manager: manager, authority: strings.Clone(authority), clock: httpClock{now: time.Now}}
	}
	if s.http.authority != authority {
		return nil, ErrInput
	}
	return &HTTPHandler{shared: s.http}, nil
}

// NewRecordHTTPHandler is trusted composition only; request data never selects
// an owner or Manager. Handler copies share both existing private lifetimes.
func NewRecordHTTPHandler(b *Bootstrap, o *RecordOwner, authority string) (*HTTPHandler, error) {
	if o == nil || o.cell == nil {
		return nil, ErrInput
	}
	c := o.cell
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.active || c.retired || c.manager != b.Authentication() {
		return nil, ErrUnavailable
	}
	h, err := NewHTTPHandler(b, authority)
	if err != nil {
		return nil, err
	}
	h.recordOwner = &RecordOwner{cell: c}
	return h, nil
}

type httpTiming struct {
	clock           *httpClock
	start, deadline time.Time
}

func startHTTPTiming(w http.ResponseWriter, clock *httpClock) httpTiming {
	start := clock.sample()
	if start.IsZero() {
		panic(http.ErrAbortHandler)
	}
	control := http.NewResponseController(w)
	if control.SetReadDeadline(start.Add(5*time.Second)) != nil {
		panic(http.ErrAbortHandler)
	}
	if control.SetWriteDeadline(start.Add(10*time.Second)) != nil {
		panic(http.ErrAbortHandler)
	}
	return httpTiming{clock, start, start.Add(10 * time.Second)}
}

func (t *httpTiming) check(r *http.Request) bool {
	if r.Context().Err() != nil {
		return false
	}
	now := t.clock.sample()
	return !now.IsZero() && !now.Before(t.start) && now.Before(t.deadline)
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clock := &fallbackHTTPClock
	if h != nil && h.shared != nil {
		clock = &h.shared.clock
	}
	h.serve(w, r, clock)
}

// The private time dependency permits deterministic invalid-receiver fixtures;
// production ServeHTTP selects only the one shared trusted transport clock.
func (h *HTTPHandler) serve(w http.ResponseWriter, r *http.Request, clock *httpClock) {
	timing := startHTTPTiming(w, clock)
	if h == nil || h.shared == nil || h.shared.owner == nil || h.shared.manager == nil || h.shared.manager.state != h.shared.owner {
		errorHTTP(503, nil, "").write(w)
		return
	}
	m := h.shared.manager
	var held workHandle
	defer func() { held.release() }()
	ownerHeld := false
	defer func() {
		if ownerHeld {
			h.recordOwner.endReserved()
		}
	}()
	var issued *Context
	issuedDelivered := false
	// Registered before any issuance: every refusal/panic owns the same one cleanup.
	defer func() {
		if issued != nil && !issuedDelivered {
			_ = m.Logout(issued)
		}
	}()
	var clearSession []string
	envelope := httpEnvelope{}
	fail := func(status int) httpResponse { return errorHTTP(status, clearSession, envelope.allow) }
	response := func() (result httpResponse) {
		var status int
		envelope, status = h.shared.envelope(r)
		if h.recordOwner == nil && (status == 0 || status == 405) {
			switch r.URL.Path {
			case "/records/browser/current", "/records/browser/review", "/records/cli/current", "/records/cli/review":
				return fail(404)
			}
		}
		if status != 0 {
			return fail(status)
		}
		recordRequest := envelope.operation == recordCurrent || envelope.operation == recordReview
		if recordRequest && h.recordOwner == nil {
			return fail(404)
		}
		if !timing.check(r) {
			return fail(503)
		} // Before reservation.
		class := authenticatedWork
		if envelope.operation == loginPage || envelope.operation == loginRequest {
			class = loginWork
		}
		var reservedTime int64
		var err error
		held, reservedTime, err = m.reserveHTTP(class)
		if err != nil {
			return fail(statusHTTP(err))
		}
		if !timing.check(r) {
			return fail(503)
		}
		var current *Context
		if envelope.hasSession {
			current, err = m.Lookup(envelope.channel, envelope.session)
			if err != nil {
				if envelope.channel == Browser && (err == ErrInput || err == ErrUnauthenticated) {
					clearSession = []string{httpCookie(sessionCookie, "", true)}
					if envelope.operation == loginPage {
						current = nil
					} else {
						return fail(statusHTTP(err))
					}
				} else {
					return fail(statusHTTP(err))
				}
			}
		} else if envelope.operation == statusRequest || envelope.operation == logoutRequest || recordRequest {
			return fail(401)
		}
		if !timing.check(r) {
			return fail(503)
		}
		if recordRequest {
			if err := h.recordOwner.beginReserved(current, held); err != nil {
				return fail(statusHTTP(err))
			}
			ownerHeld = true
			defer func() {
				if !timing.check(r) {
					result = fail(503)
					return
				}
				if err := h.recordOwner.admit(current); err != nil {
					result = fail(statusHTTP(err))
				}
			}()
			return h.recordResponse(r, envelope, current, &timing)
		}
		var secret, csrf string
		if r.Method == "POST" {
			data, status := readHTTPBody(r, &timing)
			if status != 0 {
				return fail(status)
			}
			if !timing.check(r) {
				return fail(503)
			}
			secret, csrf, status = parseHTTPBody(envelope, data)
			if status != 0 {
				return fail(status)
			}
		}
		result = httpResponse{}
		switch envelope.operation {
		case loginPage:
			if !timing.check(r) {
				return fail(503)
			}
			var nonce [32]byte
			s := h.shared.owner
			s.entropyMu.Lock()
			err = s.entropy(nonce[:])
			s.entropyMu.Unlock()
			if err != nil {
				return fail(503)
			}
			if !timing.check(r) {
				return fail(503)
			}
			cookieValue, formCSRF := preloginValues(s.epoch, reservedTime, nonce)
			cookies := append(clearSession, httpCookie(preloginCookie, cookieValue, false))
			result, status = renderHTTP(loginTemplate, s.principal, formCSRF, cookies)
			if status != 0 {
				return fail(status)
			}
			if !timing.check(r) {
				return fail(503)
			}
			if status = m.admitPrelogin(reservedTime); status != 0 {
				return fail(status)
			}
		case loginRequest:
			if envelope.channel == Browser {
				if envelope.prelogin == nil {
					return fail(403)
				}
				if status = m.verifyPrelogin(*envelope.prelogin, csrf); status != 0 {
					return fail(status)
				}
			}
			if !timing.check(r) {
				return fail(503)
			}
			pending, err := m.prepareHTTP(held, envelope.channel, secret, current)
			if err != nil {
				return fail(statusHTTP(err))
			}
			if !timing.check(r) {
				return fail(503)
			}
			session, err := pending.complete()
			if err != nil {
				return fail(statusHTTP(err))
			}
			issued = session.Context()
			if !timing.check(r) {
				return fail(503)
			}
			if envelope.channel == Browser {
				result, status = renderHTTP(sessionTemplate, issued.Principal(), session.CSRF(), []string{httpCookie(sessionCookie, session.Token(), false), httpCookie(preloginCookie, "", true)})
				if status != 0 {
					return fail(status)
				}
			} else {
				result = responseHTTP(200, []byte(`{"session":"`+session.Token()+`","expires_in":30}`+"\n"), false, nil, "")
			}
			if !timing.check(r) {
				return fail(503)
			}
			if err = m.Admit(issued, false); err != nil {
				return fail(statusHTTP(err))
			}
		case statusRequest:
			principal, sessionCSRF, err := m.httpStatusData(current)
			if err != nil {
				return fail(statusHTTP(err))
			}
			if envelope.channel == Browser {
				result, status = renderHTTP(sessionTemplate, principal, sessionCSRF, nil)
				if status != 0 {
					return fail(status)
				}
			} else {
				result = responseHTTP(200, []byte(`{"principal":"`+principal+`","channel":"cli"}`+"\n"), false, nil, "")
			}
			if !timing.check(r) {
				return fail(503)
			}
			if err = m.Admit(current, false); err != nil {
				return fail(statusHTTP(err))
			}
		case logoutRequest:
			if envelope.channel == Browser {
				if err = m.CheckCSRF(current, csrf); err != nil {
					if err == ErrUnauthenticated {
						return fail(403)
					}
					return fail(statusHTTP(err))
				}
			}
			if !timing.check(r) {
				return fail(503)
			}
			if err = m.Logout(current); err != nil {
				return fail(statusHTTP(err))
			}
			if envelope.channel == Browser {
				result = responseHTTP(200, []byte(signedOutHTML), true, []string{httpCookie(sessionCookie, "", true)}, "")
			} else {
				result = responseHTTP(200, []byte("{\"signed_out\":true}\n"), false, nil, "")
			}
		}
		if !timing.check(r) {
			return fail(503)
		} // Immediately before protected output.
		return result
	}()
	if !response.bounded() {
		response = errorHTTP(503, nil, "")
	}
	complete := response.write(w)
	if response.status == 200 && complete && timing.check(r) && issued != nil {
		issuedDelivered = true
	}
	// An error Write never acknowledges the issued session or suppresses cleanup.
}

func (m *Manager) httpStatusData(c *Context) (string, string, error) {
	s := m.state
	s.mu.Lock()
	r, err := s.exact(c)
	if err != nil {
		s.mu.Unlock()
		return "", "", err
	}
	principal, channel, raw := s.principal, r.channel, r.csrf
	s.mu.Unlock()
	csrf := ""
	if channel == Browser {
		csrf = encodeHTTPToken(raw)
	}
	return principal, csrf, nil
}
