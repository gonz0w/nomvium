// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package adminauth

import (
	"os"
	"time"
)

// No public entrypoint calls this before exact native qualification exists.
// Missing entry/resource/settlement authority refuses before any native open.
// These private capabilities cannot be decoded from policy/CLI/status bytes.
func prepareInstalledPublisher(entry publisherEntryQualification, profile publisherInstalledQualification, settlement publisherReloadSettlement, input *os.File, until time.Time) (*publisherInstalledInvocation, error) {
	if entry == nil || profile == nil || settlement == nil || input == nil || until.IsZero() || !time.Now().Before(until) || entry.admission() != nil {
		return nil, ErrNativeQualification
	}
	installation, err := acceptPublisherInstallation(nativePublisherInstallFiles{}, entry)
	if err != nil {
		return nil, err
	} // Installation FDs intentionally stay through exit.
	root, err := openPublisherStore(nativePublisherFiles{}, true)
	if err != nil || root == nil || root.policy == nil {
		if root != nil && root.disk != nil {
			root.closeInputs()
			root.disk.closeLock()
		}
		return nil, ErrNativeQualification
	}
	// The actual parsed root policy supplies the group for later atomic journal
	// writes. The opened store/lock is retained; no second open or writer exists.
	root.disk.files = nativePublisherFiles{gid: root.policy.GID}
	return wirePublisherInvocation(root, installation, profile, settlement, input, until)
}
