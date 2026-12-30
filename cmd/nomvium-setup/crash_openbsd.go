// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab && nomvium_persistent_lab && nomvium_observer_lab && nomvium_crash_lab

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

var alternateCrashes bool

func init() {
	automaticRC = append(crashMode, automaticRC...)
	crashRole = crashResolver
}

// The observer can request loss of this one foreground lab process only.
// Keep sole wait ownership until after signaling. No PID is read from disk.
func crashResolver() bool {
	dir := os.Getenv("NV_SERVICE_RUN")
	generation := os.Getenv("NV_CRASH_GENERATION")
	if !validCrashGeneration(generation, crashLimit) {
		return false
	}
	if os.Getenv("NV_CRASH_LAB") != crashLimit || filepath.Dir(dir) != "/root" || !validRunDir(filepath.Base(dir)) || !protectedParent(dir) {
		return false
	}
	request := dir + "/crash." + generation
	ready := dir + "/ready." + generation
	receipt := dir + "/reaped." + generation
	if !absent(request) || !absent(ready) || !absent(receipt) || !absent(dir+"/stop") {
		return false
	}
	conf := labFile{"/root/guard.conf", 0, 0600, []byte(filtering.LabGuardConfig())}
	port := 15353
	if alternateCrashes && (generation == "2" || generation == "4") {
		conf = labFile{"/root/standby.conf", 0, 0600, standbyConfig}
		port = 15354
	}
	if !conf.intact() {
		return false
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(stop)
	child := exec.Command("/usr/sbin/unbound", "-d", "-p", "-c", conf.name)
	child.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LC_ALL=C"}
	child.Stdout, child.Stderr = os.Stderr, os.Stderr
	if child.Start() != nil {
		return false
	}
	pid := child.Process.Pid
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	limit := time.NewTimer(750 * time.Second)
	defer limit.Stop()
	for {
		select {
		case <-stop:
		case <-limit.C:
		case <-tick.C:
			if absent(request) {
				continue
			}
			if emptyMarker(request) && emptyMarker(ready) && absent(dir+"/stop") && conf.intact() {
				err := child.Process.Kill()
				waited := child.Wait()
				if err == nil && confirmedCrash(waited, pid) {
					outage := probeLoss(port)
					if outage == "" {
						return false
					}
					record := fmt.Sprintf("NV_SIGKILL %d %d\nNV_OUTAGE %s\n", os.Getpid(), pid, outage)
					if alternateCrashes {
						record += fmt.Sprintf("NV_LOST %d\n", port)
					}
					proof := labFile{receipt, 0, 0600, []byte(record)}
					if proof.create() && proof.intact() && syncLabDir(dir) {
						os.Exit(137)
					}
				}
				return false
			}
		}
		_ = child.Process.Signal(syscall.SIGTERM)
		_ = child.Wait()
		return false
	}
}

func emptyMarker(path string) bool {
	var st syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&0022 == 0 && st.Nlink == 1 && st.Uid == 0 && st.Size == 0
}

// A single fixed UDP query, after kernel-confirmed exit and before replacement.
func probeLoss(port int) string {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return ""
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(time.Second)) != nil {
		return ""
	}
	query := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x03lab\x07example\x00\x00\x01\x00\x01")
	if n, e := c.Write(query); e != nil || n != len(query) {
		return ""
	}
	var reply [512]byte
	_, err = c.Read(reply[:])
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "REFUSED_PORT"
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return "TIMEOUT"
	}
	return ""
}
