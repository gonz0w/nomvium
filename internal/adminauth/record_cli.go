// SPDX-License-Identifier: BSD-3-Clause
//go:build !nomvium_publisher

package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"time"

	"github.com/gonz0w/nomvium/internal/records"
)

var ErrCLIUnavailable = errors.New("local management review unavailable")
var ErrCLILogoutUnknown = errors.New("management cleanup outcome unknown")

// RunLocalRecordCLI is an offline management-role tool, not a network client.
// It authenticates before starting the real protected owner and refuses while
// another owner holds the permanent lock. Nil candidate selects current state.
// This source entrypoint does not authorize operational/native activation.
func RunLocalRecordCLI(ctx context.Context, input io.Reader, candidate []byte, out io.Writer) error {
	if ctx == nil || ctx.Err() != nil || input == nil || out == nil || runtime.GOOS != "openbsd" {
		return ErrCLIUnavailable
	}
	b, err := StartBootstrap()
	if err != nil {
		return ErrCLIUnavailable
	}
	return runLocalRecordCLI(ctx, b, &managementRecords, productionOwnerFiles(), runtime.GOOS, input, candidate, out)
}

func readCLISecret(input io.Reader) (string, error) {
	if input == nil {
		return "", ErrCLIUnavailable
	}
	var line [44]byte
	used := 0
	for range len(line) {
		n, err := input.Read(line[used:])
		if n < 0 || n > len(line)-used || n == 0 || err != nil && err != io.EOF {
			return "", ErrCLIUnavailable
		}
		used += n
		if used == len(line) {
			break
		}
		if err != nil {
			return "", ErrCLIUnavailable
		}
	}
	if used != 44 || line[43] != '\n' {
		return "", ErrCLIUnavailable
	}
	secret := string(line[:43])
	if _, err := decode(secret); err != nil {
		return "", ErrCLIUnavailable
	}
	return secret, nil
}

// Private fixture dependencies cannot be selected by an operator/request.
func runLocalRecordCLI(ctx context.Context, b *Bootstrap, cell *recordOwnerCell, files ownerFiles, target string, input io.Reader, candidate []byte, out io.Writer) (resultErr error) {
	if ctx == nil || ctx.Err() != nil || b.Authentication() == nil || cell == nil || files == nil || input == nil || out == nil {
		return ErrCLIUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var draft *records.Draft
	if candidate != nil {
		var err error
		draft, err = records.ParseDraft(candidate)
		if err != nil {
			return ErrCLIUnavailable
		}
	}
	secret, err := readCLISecret(filterStageReader{ctx, input})
	if err != nil || ctx.Err() != nil {
		return ErrCLIUnavailable
	}
	m := b.Authentication()
	session, err := m.Login(CLI, secret, nil)
	if err != nil {
		return ErrCLIUnavailable
	}
	identity := session.Context()
	logoutAttempted := false
	logout := func() error { logoutAttempted = true; return m.Logout(identity) }
	defer func() {
		if !logoutAttempted && logout() != nil {
			resultErr = ErrCLILogoutUnknown
		}
	}()
	if ctx.Err() != nil {
		return ErrCLIUnavailable
	}
	o, err := cell.start(b, files, target)
	if err != nil {
		cell.retire()
		if !cell.cleanupKnown() {
			return ErrCLILogoutUnknown
		}
		return ErrCLIUnavailable
	}
	retired := false
	retire := func() bool { o.Retire(); retired = true; return o.cell.cleanupKnown() }
	defer func() {
		if !retired && !retire() {
			resultErr = ErrCLILogoutUnknown
		}
	}()
	if ctx.Err() != nil {
		return ErrCLIUnavailable
	}
	current, stamp, err := o.Current(identity)
	if err != nil {
		return ErrCLIUnavailable
	}
	var result []byte
	if draft != nil {
		if ctx.Err() != nil {
			return ErrCLIUnavailable
		}
		preview, err := o.Review(identity, stamp, draft)
		if err != nil {
			return ErrCLIUnavailable
		}
		result = preview.Export()
	} else {
		result, err = json.Marshal(struct {
			Incarnation string          `json:"incarnation"`
			Generation  uint64          `json:"generation"`
			Revision    string          `json:"revision"`
			Catalog     json.RawMessage `json:"catalog"`
		}{stamp.Incarnation, stamp.Generation, stamp.Revision, current})
		if err != nil {
			return ErrCLIUnavailable
		}
	}
	if logout() != nil {
		return ErrCLILogoutUnknown
	}
	if !retire() {
		return ErrCLILogoutUnknown
	}
	if ctx.Err() != nil {
		return ErrCLIUnavailable
	}
	result = append(bytes.Clone(result), '\n')
	n, err := out.Write(result)
	if err != nil || n != len(result) {
		return ErrCLIUnavailable
	}
	return nil
}

func (c *recordOwnerCell) cleanupKnown() bool {
	c.mu.Lock()
	idle := c.retired && !c.active && !c.starting && !c.busy
	s := c.store
	c.mu.Unlock()
	if !idle {
		return false
	}
	if s == nil {
		return true
	}
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if s.uncertain {
		return false
	}
	for _, fd := range s.held {
		if fd >= 0 {
			return false
		}
	}
	return true
}
