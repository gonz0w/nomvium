// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import "sync/atomic"

type workClass uint8

const (
	loginWork workClass = iota + 1
	authenticatedWork
)

// A handle copy aliases one private cell, including its single release guard.
// No caller or public method can create, finish or release a reservation.
type workHandle struct{ cell *workCell }
type workCell struct {
	owner *state
	class workClass
	held  atomic.Bool
}

func (s *state) claimLocked(class workClass) (workHandle, error) {
	switch class {
	case loginWork:
		if s.slots >= 2 {
			return workHandle{}, ErrBusy
		}
		s.slots++
	case authenticatedWork:
		if s.http == nil {
			return workHandle{}, ErrInput
		}
		if s.http.authenticated >= 16 {
			return workHandle{}, ErrBusy
		}
		s.http.authenticated++
	default:
		return workHandle{}, ErrInput
	}
	cell := &workCell{owner: s, class: class}
	cell.held.Store(true)
	return workHandle{cell}, nil
}

func (r workHandle) loginFor(s *state) bool {
	return r.cell != nil && r.cell.owner == s && r.cell.class == loginWork && r.cell.held.Load()
}

func (r workHandle) releaseLocked() {
	if r.cell == nil || !r.cell.held.Swap(false) {
		return
	}
	if r.cell.class == loginWork {
		r.cell.owner.slots--
	} else {
		r.cell.owner.http.authenticated--
	}
}

func (r workHandle) release() {
	if r.cell == nil {
		return
	}
	s := r.cell.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	r.releaseLocked()
}

func (m *Manager) reserveHTTP(class workClass) (workHandle, int64, error) {
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	held, err := s.claimLocked(class)
	if err != nil {
		return workHandle{}, 0, err
	}
	transferred := false
	defer func() {
		if !transferred {
			held.releaseLocked()
		}
	}()
	if err := s.sample(); err != nil {
		return workHandle{}, 0, err
	}
	transferred = true
	return held, s.last, nil
}

func (m *Manager) prepareHTTP(held workHandle, channel Channel, secret string, previous *Context) (*pendingLogin, error) {
	s := m.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return m.prepareLocked(held, channel, secret, previous)
}
