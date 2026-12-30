// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab && nomvium_persistent_lab && nomvium_observer_lab && nomvium_crash_lab && nomvium_sustained_lab && !nomvium_repeat_lab && nomvium_failover_lab

package main

import (
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

const crashLimit = "4"

func init() {
	config := strings.Replace(filtering.LabGuardConfig(), "port: 15353", "port: 15354", 1)
	standbyConfig = []byte(strings.Replace(config, "/var/run/unbound.sock", "/var/run/nvstandby.sock", 1))
	serveFailover = runFront
	alternateCrashes = bidirectional
}

// This process has no control socket, policy writer or file creation role.
// Drop privilege before accepting any packets. The shell owns its output.
func runFront() bool {
	const nobody = 32767
	if os.Getenv("NV_FAILOVER") != "1" || !protectedParent("/var/run") ||
		syscall.Setgroups([]int{nobody}) != nil || syscall.Setgid(nobody) != nil || syscall.Setuid(nobody) != nil ||
		os.Getuid() != nobody || os.Geteuid() != nobody || os.Getgid() != nobody || os.Getegid() != nobody {
		return false
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	defer signal.Stop(stop)
	c, err := net.ListenUDP("udp4", loopback(15355))
	if err != nil {
		return false
	}
	defer c.Close()
	var request [513]byte
	for {
		select {
		case <-stop:
			return true
		default:
		}
		if c.SetReadDeadline(time.Now().Add(250*time.Millisecond)) != nil {
			return false
		}
		n, peer, err := c.ReadFromUDP(request[:])
		if e, ok := err.(net.Error); ok && e.Timeout() {
			continue
		}
		if err != nil {
			return false
		}
		if !peer.IP.Equal(net.IPv4(127, 0, 0, 1)) || !fixtureQuestion(request[:n]) {
			continue
		}
		reply, route := forwardFixture(request[:n], admittedRoutes(), askResolver)
		if reply == nil {
			return false
		}
		if _, err := os.Stdout.Write([]byte{route}); err != nil {
			return false
		}
		if _, err := c.WriteToUDP(reply, peer); err != nil {
			return false
		}
	}
}

func admittedRoutes() string {
	if bidirectional {
		// A rename during read invalidates the inode check. Re-read the
		// published file, never the pending one or a cached admission.
		file := labFile{"/var/run/nv-routes", 0, 0644, nil}
		for i := 0; i < 3; i++ {
			if data, ok := file.read(2); ok {
				return string(data)
			}
		}
		return ""
	}
	var st syscall.Stat_t
	err := syscall.Lstat("/var/run/nv-primary.ready", &st)
	if err != nil && err != syscall.ENOENT || err == nil && (st.Uid != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0022 != 0 || st.Nlink != 1 || st.Size != 0) {
		return ""
	}
	if err == nil {
		return "PS"
	}
	return "S"
}
