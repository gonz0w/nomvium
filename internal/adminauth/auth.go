// SPDX-License-Identifier: BSD-3-Clause
// Package adminauth authenticates one configured management principal and loads
// its protected startup configuration. It grants no HTTP, native caller, zone,
// current-owner or publication authority.
package adminauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
)

var (
	ErrInput           = errors.New("invalid authentication input")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrThrottled       = errors.New("authentication throttled")
	ErrBusy            = errors.New("authentication capacity unavailable")
	ErrUnavailable     = errors.New("authentication unavailable")
)

type Channel uint8

const (
	Browser        Channel = 1
	CLI            Channel = 2
	secretDomain           = "nomvium-admin-secret-v1\n"
	sessionDomain          = "nomvium-admin-session-v1\n"
	csrfDomain             = "nomvium-admin-csrf-v1\n"
	refillInterval         = int64(2 * time.Second)
)

// Manager is a handle: value copies share exactly one private state, including
// rate/capacity/clock invalidation. Trusted bootstrap must construct one instance
// for all adapters. Constructing another does not revoke this state or constitute
// a legitimate recovery/restart. StartBootstrap shares this state; an actual
// service entrypoint and transport wiring remain absent.
type Manager struct{ state *state }

type state struct {
	mu            sync.Mutex
	entropyMu     sync.Mutex
	principal     string
	verifier      [32]byte
	epoch         [32]byte
	clock         func() (int64, error)
	entropy       func([]byte) error
	last          int64
	reference     int64
	budget        int64
	serial        uint64
	slots         int
	authenticated int // Shared by HTTP and current-owner review, under mu.
	poisoned      bool
	rows          [64]row
	http          *httpShared
}

type row struct {
	serial       uint64
	channel      Channel
	token, csrf  [32]byte
	issued, used int64
}

// Context is detached, opaque identity metadata, never a native capability or
// active-owner freshness proof. A protected response still requires Admit.
type Context struct {
	owner   *state
	epoch   [32]byte
	serial  uint64
	channel Channel
}

type Session struct {
	token, csrf string
	context     Context
}

func (s *Session) Token() string {
	if s == nil {
		return ""
	}
	return s.token
}

func (s *Session) CSRF() string {
	if s == nil {
		return ""
	}
	return s.csrf
}

func (s *Session) Context() *Context {
	if s == nil {
		return nil
	}
	c := s.context
	return &c
}

func (c *Context) Principal() string {
	if c == nil || c.owner == nil || c.serial == 0 {
		return ""
	}
	return c.owner.principal
}

// New is the trusted core constructor used after StartBootstrap validates its
// protected file. It does not generate credentials or load files itself.
// Production entropy is deliberately unwired in
// fixtures: pinned rand.Read may terminate on OS failure and has no core-enforced
// completion deadline. A returned private-provider error is separately handled.
func New(principal string, verifier [32]byte) (*Manager, error) {
	start := time.Now()
	return newManager(principal, verifier, func() (int64, error) {
		return time.Since(start).Nanoseconds(), nil
	}, func(dst []byte) error { _, err := rand.Read(dst); return err })
}

func newManager(principal string, verifier [32]byte, clock func() (int64, error), entropy func([]byte) error) (*Manager, error) {
	if !identifier(principal) || verifier == [32]byte{} || clock == nil || entropy == nil {
		return nil, ErrInput
	}
	now, err := clock()
	if err != nil || now < 0 {
		return nil, ErrUnavailable
	}
	s := &state{principal: strings.Clone(principal), verifier: verifier, clock: clock, entropy: entropy, last: now, reference: now, budget: 10}
	if err := entropy(s.epoch[:]); err != nil {
		return nil, ErrUnavailable
	}
	return &Manager{s}, nil
}

func identifier(value string) bool {
	if len(value) < 1 || len(value) > 32 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if c >= 'a' && c <= 'z' || i > 0 && (c >= '0' && c <= '9' || c == '-') {
			continue
		}
		return false
	}
	return true
}

func decode(value string) ([32]byte, error) {
	var out [32]byte
	if len(value) != 43 {
		return out, ErrInput
	}
	n, err := base64.RawURLEncoding.Strict().Decode(out[:], []byte(value))
	if err != nil || n != 32 || base64.RawURLEncoding.EncodeToString(out[:]) != value {
		return [32]byte{}, ErrInput
	}
	return out, nil
}

func digest(raw [32]byte) [32]byte {
	var input [len(secretDomain) + 32]byte
	copy(input[:], secretDomain)
	copy(input[len(secretDomain):], raw[:])
	return sha256.Sum256(input[:])
}

func transfer(epoch [32]byte, channel Channel, domain string, raw [32]byte) [32]byte {
	h := hmac.New(sha256.New, epoch[:])
	h.Write([]byte(domain))
	h.Write([]byte{byte(channel)})
	h.Write(raw[:])
	var result [32]byte
	h.Sum(result[:0])
	return result
}

func validChannel(c Channel) bool { return c == Browser || c == CLI }

func (s *state) poison() error {
	s.poisoned = true
	s.rows = [64]row{}
	return ErrUnavailable
}

// The caller holds mu when sampling: older concurrent samples cannot be
// committed after newer ones. No entropy/body/output work occurs under mu.
func (s *state) sample() error {
	if s.poisoned {
		return ErrUnavailable
	}
	now, err := s.clock()
	if err != nil || now < s.last {
		return s.poison()
	}
	s.last = now
	return nil
}

func (s *state) live(r *row) bool {
	if r.serial == 0 {
		return false
	}
	if r.channel == CLI {
		return s.last-r.issued < int64(30*time.Second)
	}
	return s.last-r.issued < int64(8*time.Hour) && s.last-r.used < int64(20*time.Minute)
}

func (s *state) exact(c *Context) (*row, error) {
	if c == nil || c.owner != s || c.epoch != s.epoch || c.serial == 0 {
		return nil, ErrUnauthenticated
	}
	for i := range s.rows {
		r := &s.rows[i]
		if r.serial == c.serial && r.channel == c.channel && s.live(r) {
			return r, nil
		}
	}
	return nil, ErrUnauthenticated
}

func (s *state) context(r *row) Context { return Context{s, s.epoch, r.serial, r.channel} }

func (s *state) capacity(previous *Context) error {
	if previous != nil {
		return nil
	}
	for i := range s.rows {
		if !s.live(&s.rows[i]) {
			return nil
		}
	}
	return ErrBusy
}

func (s *state) serialAvailable() error {
	if s.serial == math.MaxUint64 {
		return s.poison()
	}
	return nil
}

func (s *state) debit() error {
	whole := (s.last - s.reference) / refillInterval
	if whole >= 10-s.budget {
		s.budget = 10
		s.reference = s.last
	} else {
		s.budget += whole
		s.reference += whole * refillInterval
	}
	if s.budget == 0 {
		return ErrThrottled
	}
	s.budget--
	return nil
}

// A pending login is private synchronous implementation state, not an API,
// ticket, native authority or request-supplied callback.
type pendingLogin struct {
	owner       *state
	channel     Channel
	previous    *Context
	reservation workHandle
}

func (m *Manager) begin(channel Channel, secret string, previous *Context) (*pendingLogin, error) {
	if m == nil || m.state == nil || !validChannel(channel) || len(secret) > 43 {
		return nil, ErrInput
	}
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	held, err := s.claimLocked(loginWork)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			held.releaseLocked()
		}
	}()
	result, err := m.prepareLocked(held, channel, secret, previous)
	transferred = err == nil
	return result, err
}

// prepareLocked shares credential policy with public Login. The private caller
// already owns this reservation; it neither claims nor releases another slot.
func (m *Manager) prepareLocked(reservation workHandle, channel Channel, secret string, previous *Context) (*pendingLogin, error) {
	if m == nil || m.state == nil || !validChannel(channel) || len(secret) > 43 || !reservation.loginFor(m.state) {
		return nil, ErrInput
	}
	s := m.state
	if err := s.sample(); err != nil {
		return nil, err
	}
	if err := s.debit(); err != nil {
		return nil, err
	}
	raw, err := decode(secret)
	if err != nil {
		return nil, err
	}
	hashed := digest(raw)
	clear(raw[:]) // No guaranteed erasure of runtime/compiler copies is claimed.
	if subtle.ConstantTimeCompare(hashed[:], s.verifier[:]) != 1 {
		return nil, ErrUnauthenticated
	}
	var held *Context
	if previous != nil {
		copy := *previous
		r, err := s.exact(&copy)
		if err != nil || r.channel != channel {
			return nil, ErrUnauthenticated
		}
		held = &copy
	}
	if err := s.capacity(held); err != nil {
		return nil, err
	}
	if err := s.serialAvailable(); err != nil {
		return nil, err
	}
	return &pendingLogin{s, channel, held, reservation}, nil
}

func (p *pendingLogin) finish() (*Session, error) {
	defer p.reservation.release()
	return p.complete()
}

// HTTP retains its sole reservation through output; public finish owns release.
func (p *pendingLogin) complete() (*Session, error) {
	s := p.owner
	for range 8 {
		var raw, csrfRaw [32]byte
		s.entropyMu.Lock()
		err := s.entropy(raw[:])
		if err == nil {
			err = s.entropy(csrfRaw[:])
		}
		s.entropyMu.Unlock()
		if err != nil {
			return nil, ErrUnavailable
		}
		token := transfer(s.epoch, p.channel, sessionDomain, raw)
		csrf := transfer(s.epoch, p.channel, csrfDomain, csrfRaw)
		session, collision, err := p.commit(token, csrf)
		if err != nil {
			return nil, err
		}
		if !collision {
			return session, nil
		}
	}
	return nil, ErrUnavailable
}

func (p *pendingLogin) commit(token, csrf [32]byte) (*Session, bool, error) {
	s := p.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return nil, false, err
	}
	if p.previous != nil {
		r, err := s.exact(p.previous)
		if err != nil || r.channel != p.channel {
			return nil, false, ErrUnauthenticated
		}
	}
	if err := s.capacity(p.previous); err != nil {
		return nil, false, err
	}
	if err := s.serialAvailable(); err != nil {
		return nil, false, err
	}
	for i := range s.rows {
		if s.live(&s.rows[i]) && s.rows[i].token == token {
			return nil, true, nil
		}
	}
	index := -1
	for i := range s.rows {
		r := &s.rows[i]
		if !s.live(r) || p.previous != nil && r.serial == p.previous.serial {
			*r = row{}
			if index == -1 {
				index = i
			}
		}
	}
	s.serial++
	r := row{serial: s.serial, channel: p.channel, token: token, csrf: csrf, issued: s.last, used: s.last}
	s.rows[index] = r
	return &Session{base64.RawURLEncoding.EncodeToString(token[:]), base64.RawURLEncoding.EncodeToString(csrf[:]), s.context(&r)}, false, nil
}

func (m *Manager) Login(channel Channel, secret string, previous *Context) (*Session, error) {
	p, err := m.begin(channel, secret, previous)
	if err != nil {
		return nil, err
	}
	return p.finish()
}

func (m *Manager) Lookup(channel Channel, token string) (*Context, error) {
	if m == nil || m.state == nil || !validChannel(channel) {
		return nil, ErrInput
	}
	decoded, err := decode(token)
	if err != nil {
		return nil, err
	}
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return nil, err
	}
	for i := range s.rows {
		r := &s.rows[i]
		if r.channel == channel && s.live(r) && subtle.ConstantTimeCompare(r.token[:], decoded[:]) == 1 {
			c := s.context(r)
			return &c, nil
		}
	}
	return nil, ErrUnauthenticated
}

func (m *Manager) CheckCSRF(c *Context, csrf string) error {
	if m == nil || m.state == nil {
		return ErrInput
	}
	decoded, err := decode(csrf)
	if err != nil {
		return err
	}
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return err
	}
	r, err := s.exact(c)
	if err != nil || r.channel != Browser {
		return ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare(r.csrf[:], decoded[:]) != 1 {
		return ErrUnauthenticated
	}
	return nil
}

// Admit must precede every future protected response. Successful browser work
// refreshes only this exact live row; false never means bypass authentication.
func (m *Manager) Admit(c *Context, successful bool) error {
	if m == nil || m.state == nil {
		return ErrInput
	}
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return err
	}
	r, err := s.exact(c)
	if err != nil {
		return err
	}
	if successful && r.channel == Browser {
		r.used = s.last
	}
	return nil
}

func (m *Manager) Logout(c *Context) error {
	if m == nil || m.state == nil {
		return ErrInput
	}
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return err
	}
	r, err := s.exact(c)
	if err != nil {
		return err
	}
	*r = row{}
	return nil
}
