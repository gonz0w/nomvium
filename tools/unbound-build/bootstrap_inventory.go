// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
)

// Diagnostic fixed inventory only, not a native qualification/admission token.
// Pending is last; its failed outcome remains failed rather than being laundered.
type bootstrapInventoryItem struct {
	Mode      bootstrapMode
	Attempted bool
	Receipt   bootstrapReceipt
	Error     string
}
type bootstrapInventory struct {
	Items    [7]bootstrapInventoryItem
	Attempts int
	Error    string
}

func emptyBootstrapInventory() bootstrapInventory {
	var out bootstrapInventory
	modes := [7]bootstrapMode{"zero", "seventeen", "alias256", "negative", "large", "signal", "pending"}
	for i, m := range modes {
		out.Items[i].Mode = m
	}
	return out
}
func (r bootstrapInventory) snapshot() bootstrapInventory {
	for i := range r.Items {
		r.Items[i].Receipt.History = append([]bootstrapStep(nil), r.Items[i].Receipt.History...)
	}
	return r
}
func collectBootstrapInventory(ctx context.Context, run func(context.Context, bootstrapMode) (bootstrapReceipt, error)) (out bootstrapInventory, err error) {
	out = emptyBootstrapInventory()
	finish := func(e error) (bootstrapInventory, error) {
		if e != nil {
			out.Error = e.Error()
		}
		return out.snapshot(), e
	}
	if ctx == nil || run == nil {
		return finish(errors.New("missing inventory context/runner"))
	}
	for i := range out.Items {
		if e := ctx.Err(); e != nil {
			return finish(e)
		}
		item := &out.Items[i]
		item.Attempted = true
		out.Attempts++
		r, e := run(ctx, item.Mode)
		// Copy before allowing another callback to reuse backing history storage.
		r.History = append([]bootstrapStep(nil), r.History...)
		item.Receipt = r
		if e == nil {
			e = bootstrapQualificationStatus(item.Mode, r)
		}
		e = errors.Join(e, ctx.Err())
		if e != nil {
			item.Error = e.Error()
			return finish(e)
		}
	}
	return finish(nil)
}
func (q *bootstrapQualification) inventory(ctx context.Context, factory func() (bootstrapOps, error), args func(string, bootstrapMode) []string) (out bootstrapInventory, err error) {
	out = emptyBootstrapInventory()
	fail := func(e error) (bootstrapInventory, error) { out.Error = e.Error(); return out, e }
	if !q.mu.TryLock() {
		return fail(errors.New("qualification busy"))
	}
	defer q.mu.Unlock()
	if ctx == nil || factory == nil || q.root == nil || q.executable.file == nil {
		return fail(errors.New("unavailable inventory inputs"))
	}
	if e := ctx.Err(); e != nil {
		return fail(e)
	}
	// An inventory may not resume another preparation's partly used job allowance.
	q.preparation.mu.Lock()
	e := q.preparation.check()
	used := q.preparation.jobs != 0 || q.preparation.active
	q.preparation.mu.Unlock()
	if e != nil {
		return fail(e)
	}
	if used {
		return fail(errors.New("inventory requires fresh preparation"))
	}
	return collectBootstrapInventory(ctx, func(ctx context.Context, m bootstrapMode) (bootstrapReceipt, error) {
		return q.runLocked(ctx, m, factory, args)
	})
}

// Internal native path: fixed modes, fixed vector, fixed queue profile, no retries.
func (q *bootstrapQualification) inventoryNative(ctx context.Context) (bootstrapInventory, error) {
	return q.inventory(ctx, nativeBootstrapBindings, nil)
}
