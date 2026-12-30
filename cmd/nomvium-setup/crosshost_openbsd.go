// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab && nomvium_auto_lab && nomvium_persistent_lab && nomvium_observer_lab && nomvium_crash_lab && nomvium_crosshost_lab && !nomvium_sustained_lab && !nomvium_repeat_lab

package main

import (
	_ "embed"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

//go:embed persistent-rc.sh
var serviceRC []byte

//go:embed crosshost-observer.sh
var witnessRC []byte

var automaticRC = append([]byte("NV_CROSSHOST=1\nexport NV_CROSSHOST\n"), append(serviceRC, witnessRC...)...)

func init() { serveFailover = serveLink }

// Each host has its own private point-to-point lab link. No route to
// the other host, no listener on wildcard addresses and no control UDP.
func serveLink() bool {
	const nobody = 32767
	if os.Getenv("NV_CROSSHOST") != "1" || !protectedParent("/var/run") ||
		syscall.Setgroups([]int{nobody}) != nil || syscall.Setgid(nobody) != nil || syscall.Setuid(nobody) != nil ||
		os.Getuid() != nobody || os.Geteuid() != nobody || os.Getgid() != nobody || os.Getegid() != nobody {
		return false
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	defer signal.Stop(stop)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53), Port: 15355})
	if err != nil {
		return false
	}
	defer c.Close()
	var buf [513]byte
	for {
		select {
		case <-stop:
			return true
		default:
		}
		if c.SetReadDeadline(time.Now().Add(250*time.Millisecond)) != nil {
			return false
		}
		n, peer, err := c.ReadFromUDP(buf[:])
		if e, ok := err.(net.Error); ok && e.Timeout() {
			continue
		}
		if err != nil {
			return false
		}
		if !peer.IP.Equal(net.IPv4(192, 0, 2, 1)) || peer.Port != 53001 || !emptyMarker("/var/run/nv-primary.ready") {
			continue
		}
		reply, _ := forwardFixture(buf[:n], "P", askResolver)
		if reply == nil || !emptyMarker("/var/run/nv-primary.ready") {
			continue
		}
		if _, err = c.WriteToUDP(reply, peer); err != nil {
			return false
		}
	}
}
