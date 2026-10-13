// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin || openbsd

package main

import (
	"errors"
	"syscall"
	"time"
)

// Typed fixed queue profile. Darwin is used only by test fixtures. The OpenBSD
// factory's compiled values still require independent installed qualification.
type bootstrapQueueProfile struct {
	note          uint32
	receiptFflags uint32
	receiptFlags  uint16
	receiptFlag   uint16
	exitFlags     uint16
}

func bootstrapQueueBindings(profile bootstrapQueueProfile) (bootstrapOps, error) {
	syscall.ForkLock.RLock()
	fd, e := syscall.Kqueue()
	if e == nil {
		syscall.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if e != nil {
		return bootstrapOps{}, e
	}
	token := new(byte)
	read := func(changes []syscall.Kevent_t, receipt bool, pid int) (int, [2]bootstrapEvent, error) {
		var native [2]syscall.Kevent_t
		var values [2]bootstrapEvent
		timeout := syscall.Timespec{} // Always an explicit nonblocking poll, never NULL.
		n, e := syscall.Kevent(fd, changes, native[:], &timeout)
		if n >= 0 && n <= len(native) {
			for i := 0; i < n; i++ {
				v := native[i]
				values[i] = bootstrapEvent{Ident: uint64(v.Ident), Filter: v.Filter, Flags: v.Flags, Fflags: v.Fflags, Data: v.Data, TokenMatches: v.Udata == token}
			}
		}
		if e != nil {
			return n, values, e
		}
		return n, values, bootstrapValidateQueue(profile, pid, receipt, n, values)
	}
	return bootstrapOps{
		identity: func(pid int) (int, int, error) {
			g, e := syscall.Getpgid(pid)
			if e != nil {
				return g, 0, e
			}
			s, e := syscall.Getsid(pid)
			return g, s, e
		},
		wait: func(pid, options int) (int, uint32, error) {
			var s syscall.WaitStatus
			p, e := syscall.Wait4(pid, &s, options, nil)
			return p, uint32(s), e
		},
		register: func(pid int) (int, [2]bootstrapEvent, error) {
			v := syscall.Kevent_t{Ident: uint64(pid), Filter: syscall.EVFILT_PROC, Flags: syscall.EV_ADD | syscall.EV_CLEAR | profile.receiptFlag, Fflags: profile.note, Udata: token}
			return read([]syscall.Kevent_t{v}, true, pid)
		},
		observe: func() (int, [2]bootstrapEvent, error) { return read(nil, false, 0) },
		signal:  syscall.Kill, close: func() error { return syscall.Close(fd) }, now: time.Now, pause: time.Sleep,
	}, nil
}

func bootstrapValidateQueue(profile bootstrapQueueProfile, pid int, receipt bool, n int, values [2]bootstrapEvent) error {
	if n < 0 || n > len(values) {
		return errors.New("invalid bootstrap queue count")
	}
	if receipt && n != 1 {
		return errors.New("bootstrap queue registration count")
	}
	if !receipt && n == 0 {
		return nil
	}
	if n != 1 {
		return errors.New("extra bootstrap queue event")
	}
	v := values[0]
	if !v.TokenMatches || v.Filter != syscall.EVFILT_PROC || receipt && v.Ident != uint64(pid) {
		return errors.New("bootstrap queue identity/filter/token")
	}
	if receipt {
		if v.Flags != profile.receiptFlags || v.Fflags != profile.receiptFflags || v.Data != 0 {
			return errors.New("failed/contradictory bootstrap registration receipt")
		}
	} else if v.Flags != profile.exitFlags || v.Fflags != profile.note {
		return errors.New("unexpected bootstrap exit flags")
	}
	return nil
}
