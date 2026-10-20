// SPDX-License-Identifier: BSD-3-Clause
package records

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
)

const previewByteLimit = 256 * 1024

var ErrPreviewLimit = errors.New("record preview limit")

// ManualPreview reviews supplied intent only. It is immutable and grants no
// caller, current-state, publication or lease authority. Its zero value is absent.
type ManualPreview struct {
	data            []byte
	base, candidate string
}

func (p *ManualPreview) Export() []byte {
	if p == nil {
		return nil
	}
	return slices.Clone(p.data)
}

func (p *ManualPreview) BaseRevision() string {
	if p == nil {
		return ""
	}
	return p.base
}

func (p *ManualPreview) CandidateRevision() string {
	if p == nil {
		return ""
	}
	return p.candidate
}

// PreviewManualChange returns every changed ID with complete before/after
// snapshots and unchanged external context, after CheckManualChange succeeds.
// Both revisions identify the supplied drafts, never current/native state.
func PreviewManualChange(base, candidate *Draft) (*ManualPreview, error) {
	if err := CheckManualChange(base, candidate); err != nil {
		return nil, err
	}
	if len(base.records) > 256 || len(candidate.records) > 256 {
		return nil, ErrPreviewLimit
	}
	ids := make(map[string]struct{}, len(base.records)+len(candidate.records))
	for id := range base.records {
		ids[id] = struct{}{}
	}
	for id := range candidate.records {
		ids[id] = struct{}{}
	}
	changed, protected := []string{}, []string{}
	for id := range ids {
		before, had := base.records[id]
		after, has := candidate.records[id]
		if had && before.owner == "external" {
			protected = append(protected, id)
		} else if had != has || before != after {
			changed = append(changed, id)
		}
	}
	bound, ok := previewSizeBound(len(base.data), len(candidate.data), changed, len(protected))
	if !ok {
		return nil, ErrPreviewLimit
	}
	slices.Sort(changed)
	slices.Sort(protected)
	changes, context := make([]any, 0, len(changed)), make([]any, 0, len(protected))
	for _, id := range changed {
		var before, after any
		if r, exists := base.records[id]; exists {
			before = reviewRecord(id, r)
		}
		if r, exists := candidate.records[id]; exists {
			after = reviewRecord(id, r)
		}
		changes = append(changes, map[string]any{"id": id, "before": before, "after": after})
	}
	for _, id := range protected {
		context = append(context, reviewRecord(id, base.records[id]))
	}
	oldRevision, newRevision := base.Revision(), candidate.Revision()
	data := canonical(map[string]any{
		"version": json.Number("1"), "base_revision": oldRevision, "candidate_revision": newRevision,
		"changes": changes, "protected_records": context,
	})
	if len(data) > bound || len(data) > previewByteLimit {
		return nil, ErrPreviewLimit
	}
	return &ManualPreview{data, oldRevision, newRevision}, nil
}

func reviewRecord(id string, r record) map[string]any {
	return map[string]any{
		"id": id, "zone_id": r.zone, "name": r.name, "type": r.kind, "value": r.value,
		"ttl":   json.Number(strconv.FormatUint(r.ttl, 10)),
		"owner": map[string]any{"kind": r.owner, "source": r.source},
	}
}

// Every snapshot is already present in the two bounded source catalogs. The
// extra envelope/entry bytes include repeated IDs, nulls, keys and separators.
func previewSizeBound(baseBytes, candidateBytes int, changed []string, protected int) (int, bool) {
	if len(changed) > 512 || protected < 0 || protected > 256 {
		return 0, false
	}
	n := 256
	add := func(size int) bool {
		if size < 0 || size > previewByteLimit-n {
			return false
		}
		n += size
		return true
	}
	if !add(baseBytes) || !add(candidateBytes) {
		return 0, false
	}
	for _, id := range changed {
		if len(id) > 32 || !add(40) || !add(len(id)) {
			return 0, false
		}
	}
	return n, true
}
