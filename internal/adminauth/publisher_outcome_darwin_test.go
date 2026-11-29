// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPublisherOutcomeAppliedThenVerifiedNoApply(t *testing.T) {
	mf, rf, b, m, ctx, _ := newPublicationFixture(t)
	for _, noApply := range []bool{false, true} {
		l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx, noApply: noApply}
		defer l.finish(t)
		n := &fixturePublisherNative{responses: independentPublisherResponses(t, false)}
		root, openErr := openPublisherStore(rf, true)
		outcome, err := runPublisherHeld(root, openErr, mf, l, n)
		if err != nil || outcome == nil {
			t.Fatal("typed transaction result", err)
		}
		var output bytes.Buffer
		if outcome.write(&output) != nil {
			t.Fatal("sealed result not delivered")
		}
		record, err := parsePublisherOutcomeRecord(output.Bytes())
		kind, epoch, effects := "Applied", uint64(4), 1
		if noApply {
			kind, epoch, effects = "NoApply", 5, 0
		}
		if err != nil || record.kind != kind || record.epoch != epoch || n.calls != effects || root.state.AckGeneration != 9 || record.policy != root.state.Policy || record.incarnation != root.state.Incarnation || record.checkpoint != publisherDigest(mustRead(t, rf.path(publisherNames()[8]))) || len(rf.held) != 0 || len(mf.held) != 0 {
			t.Fatal("branch/actual seal/history/cleanup mismatch", err)
		}
		copy := *outcome
		var duplicate bytes.Buffer
		if outcome.write(&duplicate) != ErrUnavailable || copy.write(&duplicate) != ErrUnavailable || duplicate.Len() != 0 {
			t.Fatal("actual coordinator branch result was delivered again")
		}
	}
}

// Inject only at the final Clean write, leaving real earlier Busy/Observed
// commits and all real synthetic-file operations intact. No native DNS runs.
type publisherOutcomeRootFixture struct {
	*publicationFiles
	sealFault          string
	cleanSeen, renamed bool
}

func (f *publisherOutcomeRootFixture) write(fd int, data []byte) (int, error) {
	if bytes.HasPrefix(data, []byte(publisherMagic)) && len(data) > len(publisherMagic)+36 {
		var state publisherState
		if json.Unmarshal(data[len(publisherMagic)+4:len(data)-32], &state) == nil && state.Phase == "Clean" && state.Epoch == 4 {
			f.cleanSeen = true
			f.fault = f.sealFault
		}
	}
	return f.publicationFiles.write(fd, data)
}

func (f *publisherOutcomeRootFixture) renameNext() error {
	err := f.publicationFiles.renameNext()
	if err == nil && f.cleanSeen {
		f.renamed = true
	}
	return err
}

func (f *publisherOutcomeRootFixture) pread(fd int, data []byte, offset int64) (int, error) {
	n, err := f.publicationFiles.pread(fd, data, offset)
	if f.sealFault == "readback" && f.renamed && f.held[fd] == publisherNames()[8] && n > 0 {
		data[0] ^= 1
	}
	return n, err
}

func (f *publisherOutcomeRootFixture) close(fd int) error {
	name := f.held[fd]
	err := f.publicationFiles.close(fd)
	if err == nil && f.cleanSeen && (f.sealFault == "root-reader-close" && name == publisherNames()[8] || f.sealFault == "root-lock-close" && name == publisherNames()[7]) {
		return ErrUnavailable // Source must retain uncertainty; no numeric retry.
	}
	return err
}

func TestPublisherOutcomeFailuresSuppressCandidate(t *testing.T) {
	for _, fault := range []string{"startup", "native", "short-write", "write-error", "file-sync", "rename", "directory-sync", "readback", "root-reader-close", "root-lock-close", "management-reader-close", "management-lock-close"} {
		t.Run(fault, func(t *testing.T) {
			mf, rf, b, m, ctx, _ := newPublicationFixture(t)
			files := &publisherOutcomeRootFixture{publicationFiles: rf, sealFault: fault}
			l := &fixturePublisherLaunch{files: mf, b: b, manager: m, identity: ctx}
			defer l.finish(t)
			n := &fixturePublisherNative{responses: independentPublisherResponses(t, false)}
			if fault == "native" {
				n.errorAtApply = ErrUnavailable
			}
			if fault == "management-reader-close" || fault == "management-lock-close" {
				l.onTerminal = func() {
					mf.fault = "nonlock-close"
					if fault == "management-lock-close" {
						mf.fault = "lock-close"
					}
				}
			}
			root, openErr := openPublisherStore(files, true)
			if openErr != nil {
				t.Fatal("fixture startup", openErr)
			}
			if fault == "startup" {
				openErr = ErrUnavailable
			}
			outcome, err := runPublisherHeld(root, openErr, mf, l, n)
			if err == nil || outcome != nil {
				t.Fatal("failed coordinator/cleanup issued a candidate", err)
			}
			var output bytes.Buffer
			if outcome.write(&output) == nil || output.Len() != 0 {
				t.Fatal("failed transaction emitted a result")
			}
			if fault == "directory-sync" || fault == "readback" || fault == "root-reader-close" || fault == "root-lock-close" || fault == "management-lock-close" {
				// A failure may occur after new bytes reached the pathname. They
				// are retained for reconciliation, never rolled back or retried.
				if !bytes.Contains(mustRead(t, rf.path(publisherNames()[8])), []byte(`"phase":"Clean"`)) {
					t.Fatal("post-publication evidence lost")
				}
			}
		})
	}
}
