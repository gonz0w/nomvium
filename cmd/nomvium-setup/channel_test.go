// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// These are transport tests only. No setup action or installed authority.
type observer struct {
	calls int
	fault string
}

func (*observer) admit(*os.File, *net.UnixConn, time.Time) bool { return true }
func (o *observer) current(*net.UnixConn) bool {
	return o.fault != "peer" && !(o.fault == "lost" && o.calls > 0)
}
func (o *observer) placeAndRetire(f *os.File, until time.Time) error {
	o.calls++
	if !sameRoot(f) || o.fault == "partial" || !time.Now().Before(until) {
		return errors.New("refused")
	}
	if o.fault == "valid" {
		child := exec.Command(os.Args[0], "-test.run=^TestTargetInheritance$")
		child.Env = []string{"TEST_TARGET_FD=" + strconv.Itoa(int(f.Fd()))}
		return child.Run()
	}
	return nil
}

func TestTargetInheritance(t *testing.T) {
	raw, ok := os.LookupEnv("TEST_TARGET_FD")
	if !ok {
		t.Skip("child only")
	}
	fd, err := strconv.Atoi(raw)
	if err != nil || fd < 3 {
		t.Fatal("invalid test descriptor")
	}
	if sameRoot(os.NewFile(uintptr(fd), "probe")) {
		t.Fatal("target inherited")
	}
}

func TestSetupChannel(t *testing.T) {
	if setup() {
		t.Fatal("standalone setup admitted")
	}
	for _, fault := range []string{"valid", "peer", "wrong-root", "extra", "missing", "truncated", "wrong-byte", "partial", "lost", "missing-ack", "bad-ack", "extra-ack", "ack-rights", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			file := os.NewFile(uintptr(pair[0]), "client")
			peer := os.NewFile(uintptr(pair[1]), "peer")
			defer peer.Close()
			root, err := os.Open("/")
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			observer := &observer{fault: fault}
			done := make(chan bool, 1)
			deadline := time.Now().Add(4 * time.Second)
			if fault == "deadline" {
				deadline = time.Now().Add(-time.Second)
			}
			go func() { done <- consume(file, observer, deadline) }()
			var b [1]byte
			n, err := peer.Read(b[:])
			if fault != "peer" && fault != "deadline" {
				if n != 1 || err != nil || b[0] != 'G' {
					t.Fatal("grant request")
				}
				rights := []int{int(root.Fd())}
				kind := "T"
				switch fault {
				case "wrong-root":
					rights = []int{int(peer.Fd())}
				case "extra":
					rights = append(rights, rights[0])
				case "truncated":
					for len(rights) < 24 {
						rights = append(rights, rights[0])
					}
				case "missing":
					rights = nil
				case "wrong-byte":
					kind = "X"
				}
				var control []byte
				if len(rights) > 0 {
					control = syscall.UnixRights(rights...)
				}
				if err := syscall.Sendmsg(int(peer.Fd()), []byte(kind), control, nil, 0); err != nil {
					t.Fatal(err)
				}
				n, err = peer.Read(b[:])
			}
			complete := fault == "valid" || fault == "missing-ack" || fault == "bad-ack" || fault == "extra-ack" || fault == "ack-rights"
			if complete {
				if n != 1 || err != nil || b[0] != 'C' {
					t.Fatal("completion missing")
				}
				switch fault {
				case "missing-ack":
				case "bad-ack":
					_, err = peer.Write([]byte("X"))
				case "extra-ack":
					_, err = peer.Write([]byte("CC"))
				case "ack-rights":
					err = syscall.Sendmsg(int(peer.Fd()), []byte("C"), syscall.UnixRights(int(root.Fd())), nil, 0)
				default:
					_, err = peer.Write([]byte("C"))
				}
				if err != nil {
					t.Fatal(err)
				}
			} else if n != 0 {
				t.Fatal("unexpected request")
			}
			if err := syscall.Shutdown(int(peer.Fd()), syscall.SHUT_WR); err != nil && complete {
				t.Fatal(err)
			}
			if <-done != (fault == "valid") || observer.calls > 1 || (observer.calls == 1) != (complete || fault == "lost" || fault == "partial") {
				t.Fatal("wrong setup outcome")
			}
		})
	}
}
