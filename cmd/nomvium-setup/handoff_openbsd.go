// SPDX-License-Identifier: BSD-3-Clause
//go:build amd64 && nomvium_installer_lab && nomvium_handoff_lab

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/internal/adminauth"
	"github.com/gonz0w/nomvium/internal/filtering"
)

//go:embed handoff-boot.sh
var bootDriver []byte

const filterRoot = adminauth.HandoffRoot
const liveZone = "/var/unbound/nomvium/filter-a.rpz"

var standbyConfig []byte
var serveFailover func() bool

func bootFiles(zone []byte) []labFile {
	files := []labFile{
		{liveZone, 0, 0644, zone},
		{"/root/guard.conf", 0, 0600, []byte(filtering.LabGuardConfig())},
		{"/root/handoff-boot.sh", 0, 0500, bootDriver},
	}
	if standbyConfig != nil {
		files = append(files, labFile{"/root/standby.conf", 0, 0600, standbyConfig})
	}
	return files
}

func finishLab(p *stockProbe, media []byte, current func() bool, until time.Time) error {
	if !current() || len(media) != 4096 || !matchesSite((*[2048]byte)(media), p.assignment) {
		return stopStock
	}
	n, m := int(binary.BigEndian.Uint16(media[32:])), int(binary.BigEndian.Uint16(media[34:]))
	catalog, zone := media[36:36+n], media[36+n:36+n+m]
	pin, e := hex.DecodeString(managementPin)
	if e != nil || len(pin) != 32 {
		return stopStock
	}
	in, ok := adminauth.ParseLabInputs([2048]byte(media[2048:]), [32]byte(pin), p.assignment.Instance)
	if !ok {
		return stopStock
	}
	inputs, ok := adminauth.HandoffInputs(in.Policy, p.assignment.Instance, catalog, zone)
	if !ok || !protectedParent("/root") || !protectedParent("/var/unbound") || !current() {
		return stopStock
	}
	files := []labFile{{labEtc + "/owner.policy", 0, 0644, in.Policy}, {labEtc + "/owner.initial", 0, 0644, in.Initial}, {labDB + "/admin.verifier", labRole, 0600, in.Verifier}, {labDB + "/owner.lock", labRole, 0600, nil}}
	intact := func() bool {
		if !current() || !labInventory(true) || !matchChild() || !labAccount(true) || !absent(labDB+"/owner.next") {
			return false
		}
		state, ok := (labFile{labDB + "/owner.state", labRole, 0600, nil}).read(196608)
		if !ok || !in.Prepared(state) {
			return false
		}
		for _, f := range files {
			if !f.intact() {
				return false
			}
		}
		h, err := labMeasure(stockMember, 32<<20)
		return err == nil && h == p.assignment.Setup && current()
	}
	if !intact() || !labDirectory(filterRoot, "/root", 0, 0700) {
		return stopStock
	}
	for _, dir := range []string{"/etc", "/etc/nomvium", "/var", "/var/db", "/var/db/nomvium-filter", "/var/unbound", "/var/unbound/nomvium", "/var/unbound/etc"} {
		mode := os.FileMode(0755)
		if dir == "/var/db/nomvium-filter" {
			mode = 0700
		}
		path := filterRoot + dir
		if !current() || !labDirectory(path, filepath.Dir(path), 0, mode) {
			return stopStock
		}
	}
	place := func(f labFile) bool {
		if !current() || !f.create() || !f.intact() || !syncLabDir(filepath.Dir(f.name)) {
			return false
		}
		files = append(files, f)
		return true
	}
	for _, input := range inputs {
		if !place(labFile{filterRoot + input.Path, 0, input.Mode, input.Bytes}) {
			return stopStock
		}
	}
	if !intact() || !stockMarker(until, "NV_HANDOFF_INPUTS\n") || !current() {
		return stopStock
	}
	ctx, cancel := context.WithDeadline(context.Background(), until)
	defer cancel()
	cmd := labCommand(ctx, "prepare")
	var reply labReply
	cmd.Stdout = &reply
	if cmd.Run() != nil || ctx.Err() != nil || len(reply.data) != sha256.Size || !intact() {
		return stopStock
	}
	prepared, ok := ledgerFile()
	if !ok || !bytes.Equal(reply.data, prepared.dataDigest()) {
		return stopStock
	}
	files = append(files, prepared, labFile{filterRoot + liveZone, 0, 0644, zone}, labFile{filterRoot + "/var/db/nomvium-filter/filter.catalog", 0, 0600, catalog})
	if !intact() || !stockMarker(until, "NV_FILTER_PREPARED\n") || !current() || !labDirectory("/var/unbound/nomvium", "/var/unbound", 0, 0755) {
		return stopStock
	}
	for _, f := range bootFiles(zone) {
		if !place(f) {
			return stopStock
		}
	}
	if !intact() || !installAutomatic(p.assignment.Setup, place, append(bootFiles(zone),
		labFile{filterRoot + liveZone, 0, 0644, zone},
		labFile{filterRoot + "/var/db/nomvium-filter/filter.catalog", 0, 0600, catalog})) ||
		!intact() || !stockMarker(until, "NV_HANDOFF_READY\n") || !current() {
		return stopStock
	}
	return nil
}

func ledgerFile() (labFile, bool) {
	f := labFile{filterRoot + "/var/db/nomvium-filter/filter.state", 0, 0600, nil}
	var ok bool
	f.data, ok = f.read(32768)
	return f, ok && len(f.data) > 0
}

func (f labFile) dataDigest() []byte {
	sum := sha256.Sum256(f.data)
	return sum[:]
}

func labCommand(ctx context.Context, role string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, stockMember, role)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	return cmd
}

var crashRole func() bool

func runHandoffRole() bool {
	if len(os.Args) != 2 || os.Args[0] != stockMember || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || !stockRoot() {
		return false
	}
	key, e := hex.DecodeString(stockLaunchKey)
	if e != nil || len(key) != 32 {
		return false
	}
	instance := sha256.Sum256(key)
	v, e := syscall.Sysctl("kern.version")
	if e != nil {
		return false
	}
	if strings.Contains(v, "(RAMDISK_CD)") {
		if os.Args[1] != "prepare" || !adminauth.HandoffWriter(true, instance, nil, os.Stdout) {
			return false
		}
		return true
	}
	if !strings.Contains(v, "(GENERIC.MP)") || !protectedParent(filterRoot) {
		return false
	}
	switch os.Args[1] {
	case "crash-child":
		return crashRole != nil && crashRole()
	case "front":
		return serveFailover != nil && serveFailover()
	case "standby":
		return standbyConfig != nil && driveHandoff(true)
	case "load":
		return driveHandoff(false)
	case "writer":
		return adminauth.HandoffWriter(false, instance, os.Stdin, os.Stdout)
	}
	return false
}

func driveHandoff(standby bool) bool {
	zone, ok := (labFile{filterRoot + liveZone, 0, 0644, nil}).read(2048)
	if !ok || len(zone) == 0 {
		return false
	}
	files := append(bootFiles(zone), labFile{filterRoot + liveZone, 0, 0644, zone})
	intact := func() bool {
		for _, f := range files {
			if !f.intact() {
				return false
			}
		}
		return absent("/var/unbound/nomvium/filter-b.rpz")
	}
	if !intact() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := labCommand(ctx, "writer")
	in, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	out, err := cmd.StdinPipe()
	if err != nil {
		return false
	}
	if cmd.Start() != nil {
		return false
	}
	good := adminauth.HandoffControls(in, out, func(args []string) ([]byte, error) {
		if !intact() {
			return nil, stopStock
		}
		if standby {
			args[1] = "/root/standby.conf"
		}
		helper := exec.CommandContext(ctx, "/usr/sbin/unbound-control", args...)
		helper.Env = cmd.Env
		helper.WaitDelay = time.Second
		var reply limitedReply
		helper.Stdout = &reply
		if helper.Run() != nil || !intact() {
			return nil, stopStock
		}
		return reply.Bytes(), nil
	})
	if !good {
		cancel()
	}
	return cmd.Wait() == nil && good && ctx.Err() == nil && intact()
}

type limitedReply struct{ buf bytes.Buffer }

func (r *limitedReply) Write(b []byte) (int, error) {
	if len(b) > 512-r.buf.Len() {
		return 0, io.ErrShortWrite
	}
	return r.buf.Write(b)
}
func (r *limitedReply) Bytes() []byte { return r.buf.Bytes() }
