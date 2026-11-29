// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
)

const publisherOutcomeDomain = "nomvium-publisher-outcome-v1"
const publisherOutcomeLimit = 512

// Record data is untrusted. Parsing it issues no branch, native qualification,
// cleanup receipt or foreground success. The qualified invocation owner must
// independently match the protected seal and its actual ordinary P exit.
type publisherOutcomeRecord struct {
	kind, policy, incarnation, checkpoint string
	epoch                                 uint64
}

func (r publisherOutcomeRecord) bytes() ([]byte, error) {
	if (r.kind != "Applied" && r.kind != "NoApply") || r.epoch == 0 ||
		!digestText(r.policy) || !identifier(r.incarnation) || !digestText(r.checkpoint) {
		return nil, ErrInput
	}
	line := []byte(publisherOutcomeDomain + " " + r.kind + " " + strconv.FormatUint(r.epoch, 10) + " " + r.policy + " " + r.incarnation + " " + r.checkpoint + "\n")
	if len(line) > publisherOutcomeLimit {
		return nil, ErrInput
	}
	return line, nil
}

func parsePublisherOutcomeRecord(data []byte) (publisherOutcomeRecord, error) {
	var r publisherOutcomeRecord
	if len(data) == 0 || len(data) > publisherOutcomeLimit || data[len(data)-1] != '\n' {
		return r, ErrInput
	}
	fields := strings.Split(string(data[:len(data)-1]), " ")
	if len(fields) != 6 || fields[0] != publisherOutcomeDomain {
		return r, ErrInput
	}
	epoch, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return r, ErrInput
	}
	r = publisherOutcomeRecord{kind: fields[1], epoch: epoch, policy: fields[3], incarnation: fields[4], checkpoint: fields[5]}
	canonical, err := r.bytes()
	if err != nil || !bytes.Equal(data, canonical) {
		return publisherOutcomeRecord{}, ErrInput
	}
	return r, nil
}

// Only the actual coordinator's successful Applied/NoApply branches create this
// private result. Its fields are finalized after all deferred cleanup succeeds.
// In particular there is no record/state-to-outcome constructor.
// Nonzero-sized private identities distinguish a real branch result from plain
// decoded/copied record data. They are never serialized or returned by parsing.
var publisherAppliedStamp, publisherNoApplyStamp byte

type publisherOutcome struct {
	record publisherOutcomeRecord
	stamp  *byte
	// Copies share the actual branch result's one output attempt. No guard is
	// issued by parsing, and an uncertain or stalled writer never refunds it.
	delivery *atomic.Bool
}

func (o *publisherOutcome) write(output io.Writer) (result error) {
	if o == nil || o.delivery == nil || !o.delivery.CompareAndSwap(false, true) {
		return ErrUnavailable
	}
	if output == nil {
		return ErrUnavailable
	}
	if !(o.stamp == &publisherAppliedStamp && o.record.kind == "Applied" ||
		o.stamp == &publisherNoApplyStamp && o.record.kind == "NoApply") {
		return ErrUnavailable
	}
	line, err := o.record.bytes()
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		if recover() != nil {
			result = ErrUnavailable // Fixed class; no second I/O after a panic.
		}
	}()
	// One complete, bounded write. No retry after partial/uncertain delivery.
	n, err := output.Write(line)
	if err != nil || n != len(line) {
		return ErrUnavailable
	}
	return nil
}
