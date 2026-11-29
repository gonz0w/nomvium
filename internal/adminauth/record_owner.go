// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"sync"

	"github.com/gonz0w/nomvium/internal/ownercheckpoint"
	"github.com/gonz0w/nomvium/internal/records"
)

// RecordOwner supplies authenticated committed-intent review only. Copies alias
// one private lifetime. Fixed source startup binds explicit protected initial
// provenance; native activation and filesystem qualification remain incomplete.
// Neither a Context, checkpoint nor request catalog can construct this handle.
type RecordOwner struct{ cell *recordOwnerCell }

// beginReserved borrows the outer HTTP request's exact live Manager slot. The
// request retains ownership through rendering/output; only owner work is added.
func (o *RecordOwner) beginReserved(ctx *Context, held workHandle) error {
	if o == nil || o.cell == nil {
		return ErrUnavailable
	}
	c := o.cell
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.active || c.retired {
		return ErrUnavailable
	}
	if c.busy {
		return ErrBusy
	}
	s := c.manager.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if held.cell == nil || held.cell.owner != s || held.cell.class != authenticatedWork || !held.cell.held.Load() {
		return ErrInput
	}
	if err := s.sample(); err != nil {
		return err
	}
	if _, err := s.exact(ctx); err != nil {
		return err
	}
	c.busy = true
	return nil
}

func (o *RecordOwner) endReserved() {
	c := o.cell
	c.mu.Lock()
	c.busy = false
	closeNow, store := c.retired, c.store
	c.mu.Unlock()
	if closeNow && store != nil {
		store.closeLock()
	}
}

type recordOwnerCell struct {
	mu                                         sync.Mutex
	attempted, starting, active, retired, busy bool
	manager                                    *Manager
	store                                      *recordStore
	checkpoint                                 *ownercheckpoint.Checkpoint
	current                                    *records.Draft
	authority                                  *records.ManualAuthority
}

// start is private source integration, never a request/provider API. Fixed-file
// source composition exists; tests bind only fresh synthetic files.
func (c *recordOwnerCell) start(b *Bootstrap, f ownerFiles, target string) (*RecordOwner, error) {
	return c.startBound(b, f, target, nil)
}

func (c *recordOwnerCell) startBound(b *Bootstrap, f ownerFiles, target string, binding *publisherBinding) (*RecordOwner, error) {
	c.mu.Lock()
	if c.starting {
		c.mu.Unlock()
		return nil, ErrBusy
	}
	if c.attempted || c.retired {
		c.mu.Unlock()
		return nil, ErrInitialized
	}
	c.attempted, c.starting = true, true
	c.mu.Unlock()
	var store *recordStore
	var current *records.Draft
	var authority *records.ManualAuthority
	var err error
	if target != "openbsd" || b.Authentication() == nil || b.Authentication().state == nil || f == nil {
		err = ErrUnavailable
	} else {
		store, current, authority, err = loadRecordStoreBound(b, f, binding)
	}
	if err == nil {
		c.mu.Lock()
		admitted := !c.retired
		c.mu.Unlock() // Durable-write admission: retirement cannot retract I/O.
		if !admitted {
			err = ErrUnavailable
		} else {
			err = store.commit()
		}
	}
	if store != nil && !store.closeStartup() {
		err = ErrUnavailable
	}
	c.mu.Lock()
	c.starting = false
	c.store = store // Retain unknown cleanup/known lock; no same-process retry.
	if err == nil && !c.retired {
		c.checkpoint, err = ownercheckpoint.Parse(store.staged)
		if err != nil {
			c.mu.Unlock()
			store.closeLock()
			return nil, ErrUnavailable
		}
		c.manager, c.current, c.authority = b.Authentication(), current, authority
		c.active = true
		c.mu.Unlock()
		return &RecordOwner{c}, nil
	}
	c.mu.Unlock()
	if store != nil {
		store.closeLock()
	}
	return nil, ErrUnavailable
}

// Retire revokes new/final admission immediately. It never waits for filesystem
// I/O or assumes a deadline proves reclamation. The last pure worker releases
// the lifetime lock after draining. It is not a native publisher retirement.
func (o *RecordOwner) Retire() {
	if o != nil && o.cell != nil {
		o.cell.retire()
	}
}

func (c *recordOwnerCell) retire() {
	c.mu.Lock()
	c.retired, c.active = true, false
	closeNow := !c.starting && !c.busy
	store := c.store
	c.mu.Unlock()
	if closeNow && store != nil {
		store.closeLock()
	}
}

func (o *RecordOwner) begin(ctx *Context) (workHandle, error) {
	if o == nil || o.cell == nil {
		return workHandle{}, ErrUnavailable
	}
	c := o.cell
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.active || c.retired || c.authority == nil {
		return workHandle{}, ErrUnavailable
	}
	if c.busy {
		return workHandle{}, ErrBusy
	}
	s := c.manager.state
	s.mu.Lock() // Fixed order: owner then authentication; no inverse path.
	defer s.mu.Unlock()
	if err := s.sample(); err != nil {
		return workHandle{}, err
	}
	if _, err := s.exact(ctx); err != nil {
		return workHandle{}, err
	}
	held, err := s.claimLocked(authenticatedWork)
	if err == nil {
		c.busy = true
	}
	return held, err
}

func (o *RecordOwner) admit(ctx *Context) error {
	c := o.cell
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.active || c.retired || !c.busy {
		return ErrUnavailable
	}
	return c.manager.Admit(ctx, false) // Joint response-admission point.
}

func (o *RecordOwner) release(held workHandle) {
	c := o.cell
	c.mu.Lock()
	held.release()
	c.busy = false
	closeNow, store := c.retired, c.store
	c.mu.Unlock()
	if closeNow && store != nil {
		store.closeLock()
	}
}

// Current returns the complete committed intended catalog, never observed DNS.
// The stamp is historical metadata once admitted, not a later apply capability.
func (o *RecordOwner) Current(ctx *Context) ([]byte, records.AuthorityStamp, error) {
	held, err := o.begin(ctx)
	if err != nil {
		return nil, records.AuthorityStamp{}, err
	}
	defer o.release(held)
	data, stamp := o.cell.current.Export(), o.cell.authority.Stamp()
	if err := o.admit(ctx); err != nil {
		return nil, records.AuthorityStamp{}, err
	}
	return data, stamp, nil
}

// Review computes a complete detached review against this owner, then jointly
// rechecks owner/session even on policy error. It never writes the candidate.
func (o *RecordOwner) Review(ctx *Context, expected records.AuthorityStamp, candidate *records.Draft) (*records.ManualPreview, error) {
	held, err := o.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer o.release(held)
	result, policyErr := o.cell.authority.ReviewManualChange(ctx.Principal(), expected, candidate, candidate.Revision())
	if err := o.admit(ctx); err != nil {
		return nil, err
	}
	return result, policyErr
}
