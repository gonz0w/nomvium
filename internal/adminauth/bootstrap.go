// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"runtime"
	"strings"
	"sync/atomic"
)

var (
	ErrConfiguration = errors.New("administrator configuration unavailable")
	ErrInitialized   = errors.New("administrator bootstrap already initialized")
)

const configurationLimit = 4096

type bootstrapConfig struct {
	principal string
	verifier  [32]byte
	policy    string
}

// Bootstrap is a detached handle over immutable startup configuration. Its
// policy reference is an opaque label, never current-owner or zone authority.
type Bootstrap struct{ value *bootstrapValue }

type bootstrapValue struct {
	manager *Manager
	policy  string
}

const (
	bootstrapEmpty uint32 = iota
	bootstrapStarting
	bootstrapReady
	bootstrapFailed
)

type bootstrapState struct {
	phase atomic.Uint32
	value atomic.Pointer[bootstrapValue]
}

var managementBootstrap bootstrapState

// StartBootstrap attempts the fixed OpenBSD verifier-file startup exactly once.
// Failure requires stopping management; there is no retry, reload or reset.
// It creates no path, credential, account, service or native publication owner.
func StartBootstrap() (*Bootstrap, error) {
	return managementBootstrap.start(func() (bootstrapConfig, error) {
		return loadVerifier(productionVerifierFiles(), runtime.GOOS)
	}, New)
}

// CurrentBootstrap performs no I/O and never waits for startup. Every ready
// handle returns exactly the same Manager, including after its clock is poisoned.
func CurrentBootstrap() (*Bootstrap, error) { return managementBootstrap.current() }

func (b *Bootstrap) Authentication() *Manager {
	if b == nil || b.value == nil {
		return nil
	}
	return b.value.manager
}

func (b *Bootstrap) PolicyReference() string {
	if b == nil || b.value == nil {
		return ""
	}
	return b.value.policy
}

func (s *bootstrapState) start(load func() (bootstrapConfig, error), factory func(string, [32]byte) (*Manager, error)) (*Bootstrap, error) {
	if !s.phase.CompareAndSwap(bootstrapEmpty, bootstrapStarting) {
		switch s.phase.Load() {
		case bootstrapStarting:
			return nil, ErrBusy
		case bootstrapReady:
			return nil, ErrInitialized
		default:
			return nil, ErrUnavailable
		}
	}

	config, err := load()
	if err != nil {
		s.phase.Store(bootstrapFailed)
		if errors.Is(err, ErrConfiguration) {
			return nil, ErrConfiguration
		}
		return nil, ErrUnavailable
	}
	m, err := factory(config.principal, config.verifier)
	if err != nil || m == nil || m.state == nil || m.state.principal != config.principal || m.state.verifier != config.verifier {
		s.phase.Store(bootstrapFailed)
		return nil, ErrUnavailable
	}
	value := &bootstrapValue{manager: m, policy: strings.Clone(config.policy)}
	s.value.Store(value)
	s.phase.Store(bootstrapReady)
	return &Bootstrap{value: value}, nil
}

func (s *bootstrapState) current() (*Bootstrap, error) {
	switch s.phase.Load() {
	case bootstrapStarting:
		return nil, ErrBusy
	case bootstrapReady:
		if value := s.value.Load(); value != nil {
			return &Bootstrap{value: value}, nil
		}
	}
	return nil, ErrUnavailable
}

func parseVerifier(data []byte) (bootstrapConfig, error) {
	var zero bootstrapConfig
	if len(data) < 1 || len(data) > configurationLimit {
		return zero, ErrConfiguration
	}
	var lines [4][]byte
	remaining := data
	for i := range lines {
		end := bytes.IndexByte(remaining, '\n')
		if end < 0 {
			return zero, ErrConfiguration
		}
		lines[i], remaining = remaining[:end], remaining[end+1:]
	}
	if len(remaining) != 0 || !bytes.Equal(lines[0], []byte("nomvium-admin-verifier-v1")) {
		return zero, ErrConfiguration
	}
	principal, okPrincipal := bytes.CutPrefix(lines[1], []byte("principal="))
	verifier, okVerifier := bytes.CutPrefix(lines[2], []byte("verifier="))
	policy, okPolicy := bytes.CutPrefix(lines[3], []byte("policy="))
	if !okPrincipal || !okVerifier || !okPolicy || !identifier(string(principal)) || !identifier(string(policy)) || len(verifier) != 64 {
		return zero, ErrConfiguration
	}
	for _, c := range verifier {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return zero, ErrConfiguration
		}
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], verifier); err != nil || digest == [32]byte{} {
		return zero, ErrConfiguration
	}
	return bootstrapConfig{principal: strings.Clone(string(principal)), verifier: digest, policy: strings.Clone(string(policy))}, nil
}

// verifierFacts intentionally omits access time. Every included field must stay
// equal; these observations are consistency checks, not a same-UID/root snapshot.
type verifierFacts struct {
	device, size                     int64
	inode, links                     uint64
	uid, gid, mode                   uint32
	mtimeS, mtimeNS, ctimeS, ctimeNS int64
	flags, generation                uint32
}

type verifierFiles interface {
	effectiveUID() int64
	lstat(string) (verifierFacts, error)
	open(string, bool) (int, error)
	fstat(int) (verifierFacts, error)
	pread(int, []byte, int64) (int, error)
	close(int) error
}

func verifierNames() [5]string {
	return [5]string{"/", "/var", "/var/db", "/var/db/nomvium-management", "/var/db/nomvium-management/admin.verifier"}
}

func validVerifierFacts(f verifierFacts, node int, uid uint32) bool {
	const typeMask, directory, regular, special = uint32(0o170000), uint32(0o040000), uint32(0o100000), uint32(0o7000)
	if f.mode&special != 0 {
		return false
	}
	if node < 4 {
		if f.mode&typeMask != directory || f.links == 0 {
			return false
		}
		if node < 3 {
			return f.uid == 0 && f.mode&0o022 == 0
		}
		return f.uid == uid && f.mode&0o777 == 0o700
	}
	return f.mode&typeMask == regular && f.uid == uid && f.mode&0o777 == 0o600 && f.links == 1 && f.size >= 1 && f.size <= configurationLimit
}

func loadVerifier(files verifierFiles, target string) (bootstrapConfig, error) {
	if target != "openbsd" {
		return bootstrapConfig{}, ErrUnavailable
	}
	uid := files.effectiveUID()
	if uid <= 0 || uid > math.MaxUint32 {
		return bootstrapConfig{}, ErrConfiguration
	}
	var data [configurationLimit + 1]byte
	n, err := readVerifier(files, uint32(uid), data[:])
	if err != nil {
		return bootstrapConfig{}, ErrConfiguration
	}
	return parseVerifier(data[:n])
}

// readVerifier uses full fixed names under the root-protected ancestry contract.
// It does not provide descriptor-relative lookup, ACL checks or an I/O deadline.
func readVerifier(files verifierFiles, uid uint32, data []byte) (n int, err error) {
	names := verifierNames()
	var held [5]int
	var expected [5]verifierFacts
	opened := 0
	defer func() {
		for i := opened - 1; i >= 0; i-- {
			if files.close(held[i]) != nil {
				n, err = 0, ErrConfiguration
			}
		}
	}()
	for i, name := range names {
		before, e := files.lstat(name)
		if e != nil || !validVerifierFacts(before, i, uid) {
			return 0, ErrConfiguration
		}
		fd, e := files.open(name, i < 4)
		if e != nil || fd < 0 {
			return 0, ErrConfiguration
		}
		held[opened], opened = fd, opened+1
		after, e := files.fstat(fd)
		if e != nil || !validVerifierFacts(after, i, uid) || after != before {
			return 0, ErrConfiguration
		}
		expected[i] = before
	}
	n, err = files.pread(held[4], data, 0)
	if err != nil || n != int(expected[4].size) || n < 1 || n > configurationLimit {
		return 0, ErrConfiguration
	}
	var second [configurationLimit + 1]byte
	m, e := files.pread(held[4], second[:], 0)
	if e != nil || m != n || !bytes.Equal(data[:n], second[:m]) {
		return 0, ErrConfiguration
	}
	for i := len(names) - 1; i >= 0; i-- {
		after, e := files.fstat(held[i])
		if e != nil || !validVerifierFacts(after, i, uid) || after != expected[i] {
			return 0, ErrConfiguration
		}
		named, e := files.lstat(names[i])
		if e != nil || !validVerifierFacts(named, i, uid) || named != expected[i] {
			return 0, ErrConfiguration
		}
	}
	return n, nil
}
