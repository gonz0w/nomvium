// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

var startupRootPattern = regexp.MustCompile(`^/var/dns-lab-startup\.[a-zA-Z0-9]{8}$`)

const traceRawCap = 8 << 20
const traceTextCap = 16 << 20
const traceHelperCap = 64 << 10
const traceBudget = 30 * time.Second
const tracePollCap = 300
const traceFlags = uint64(0x80000216) // Root-set syscall, sysret, I/O and USER; no inheritance.

type traceSnapshot struct {
	Observation          startupObservation
	Threads, ParentFiles string
}

type traceHelperReceipt struct {
	Args                []string
	PID, Exit           int
	Reaped, GroupAbsent bool
	Stdout, Stderr      []byte
	Error               string
}

type startupTraceReceipt struct {
	PID, TID, Polls                        int
	Mode                                   udpprobe.Mode
	Directory, RawPath                     string
	Before, Attached                       traceSnapshot
	Attempted, Cleared, Passed             bool
	Raw, RawAfter, Decoded                 []byte
	RawSHA256, DecodedSHA256, StderrSHA256 string
	Helpers                                []traceHelperReceipt
	Error                                  string
}

type startupTrace struct {
	child                                                        *exec.Cmd
	arm                                                          startupArm
	root                                                         string
	stderr                                                       *os.File
	stderrIdentity, rootIdentity, directoryIdentity, rawIdentity os.FileInfo
	directory, raw                                               string
	started, lastPoll                                            time.Time
	uid, gid, clearAttempts                                      int
	receipt                                                      startupTraceReceipt
	observe                                                      func(int) (traceSnapshot, error)
	run                                                          func([]string) traceHelperReceipt
	now                                                          func() time.Time
	attachedComplete                                             bool
	failure                                                      *startupFailureTrigger
	failureDecoding                                              bool
	failureCapture                                               *startupFailureCapture
}

// The native startup lifecycle reserves the direct foreground child until
// Finish/Abort completes, then reaps it.
func nativeStartupTrace(child *exec.Cmd, arm startupArm, root string, stderr *os.File) (*startupTrace, error) {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return nil, errors.New("native OpenBSD root collector only")
	}
	if !startupRootPattern.MatchString(root) {
		return nil, errors.New("trace startup root namespace")
	}
	st, e := os.Lstat(root)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0755 {
		return nil, errors.New("trace startup root type/mode")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 {
		return nil, errors.New("trace startup root owner")
	}
	expected := startupCommand(arm, root, stderr)
	if !regexp.MustCompile(`^/var/dns-lab-source\.[a-zA-Z0-9]{8}/diagnostic-objects/unbound$`).MatchString(arm.Binary) || arm.Name != "traced-"+arm.Value || stderr == nil || stderr.Name() != filepath.Join(root, arm.Name+".stderr") {
		return nil, errors.New("native trace fixed arm/capture namespace")
	}
	if child == nil || child.Dir != root || strings.Join(child.Env, "\x00") != strings.Join(expected.Env, "\x00") || strings.Join(child.Args, "\x00") != strings.Join(startupCommand(arm, root, stderr).Args, "\x00") || child.Stderr != stderr {
		return nil, errors.New("native trace launch/capture mismatch")
	}
	capture, e := stderr.Stat()
	if e != nil {
		return nil, e
	}
	captureOwner, ok := capture.Sys().(*syscall.Stat_t)
	if !ok || captureOwner.Uid != 0 {
		return nil, errors.New("native trace capture owner")
	}
	u, e := user.Lookup("_unbound")
	if e != nil {
		return nil, e
	}
	uid, e := strconv.Atoi(u.Uid)
	if e != nil {
		return nil, e
	}
	gid, e := strconv.Atoi(u.Gid)
	if e != nil {
		return nil, e
	}
	t, e := newStartupTrace(child, arm, root, stderr, uid, gid, nativeTraceSnapshot)
	if e == nil {
		t.run = t.nativeHelper
	}
	return t, e
}

func nativeTraceSnapshot(pid int) (traceSnapshot, error) {
	o, e := startupObserve(pid)
	if e != nil {
		return traceSnapshot{}, e
	}
	threads, e := startupMetadata("/bin/ps", "-H", "-p", strconv.Itoa(pid), "-o", "pid=,ppid=,tid=")
	if e != nil {
		return traceSnapshot{}, e
	}
	parent, e := startupMetadata("/usr/bin/fstat", "-n", "-p", strconv.Itoa(os.Getpid()))
	return traceSnapshot{o, threads, parent}, e
}

// Test injection is internal to this development command. Production entry must
// use nativeStartupTrace; no caller-supplied executable, flags or shell text.
func newStartupTrace(child *exec.Cmd, arm startupArm, root string, stderr *os.File, uid, gid int, observe func(int) (traceSnapshot, error)) (*startupTrace, error) {
	if child == nil || child.Process == nil || child.Process.Pid <= 0 || child.ProcessState != nil || child.SysProcAttr == nil || !child.SysProcAttr.Setsid || stderr == nil || observe == nil || uid <= 0 || gid <= 0 {
		return nil, errors.New("trace requires owned unreaped session leader")
	}
	if !arm.Present || arm.Invalid || (arm.Value != "off" && arm.Value != "on") || arm.Mode != map[string]udpprobe.Mode{"off": udpprobe.Disabled, "on": udpprobe.Enabled}[arm.Value] {
		return nil, errors.New("trace requires explicit valid off/on control")
	}
	st, e := stderr.Stat()
	path, pe := os.Lstat(stderr.Name())
	if e != nil || pe != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !os.SameFile(st, path) || filepath.Dir(stderr.Name()) != root {
		return nil, errors.New("trace stderr identity/namespace")
	}
	rst, e := os.Lstat(root)
	if e != nil || !rst.IsDir() || rst.Mode().Perm() != 0755 {
		return nil, errors.New("trace root type/mode")
	}
	dir := filepath.Join(root, "trace-"+arm.Value)
	if e := os.Mkdir(dir, 0700); e != nil {
		return nil, e
	}
	ds, e := os.Lstat(dir)
	if e != nil {
		return nil, e
	}
	raw := filepath.Join(dir, "native.ktrace")
	f, e := os.OpenFile(raw, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	rs, e := f.Stat()
	closeErr := f.Close()
	if e != nil || closeErr != nil {
		return nil, errors.Join(e, closeErr)
	}
	return &startupTrace{child: child, arm: arm, root: root, stderr: stderr, stderrIdentity: st, rootIdentity: rst, uid: uid, gid: gid, directoryIdentity: ds, rawIdentity: rs, directory: dir, raw: raw, observe: observe, now: time.Now,
		receipt: startupTraceReceipt{PID: child.Process.Pid, Mode: arm.Mode, Directory: dir, RawPath: raw}}, nil
}

func (t *startupTrace) fail(e error) error {
	if e != nil {
		t.receipt.Passed = false
		if t.receipt.Error != "" {
			e = errors.Join(errors.New(t.receipt.Error), e)
		}
		t.receipt.Error = e.Error()
	}
	return e
}

func samePrivateFile(path string, expected os.FileInfo, mode os.FileMode) error {
	st, e := os.Lstat(path)
	if e != nil || expected == nil || !os.SameFile(st, expected) || st.Mode().Perm() != mode || st.Mode().Type() != expected.Mode().Type() {
		return errors.Join(e, errors.New("trace namespace/type/mode changed"))
	}
	old, ok := expected.Sys().(*syscall.Stat_t)
	next, nok := st.Sys().(*syscall.Stat_t)
	if !ok || !nok || old.Uid != next.Uid || old.Gid != next.Gid || st.Mode().IsRegular() && (old.Nlink != next.Nlink || next.Nlink != 1) {
		return errors.New("trace owner/link count changed")
	}
	return nil
}

func (t *startupTrace) files() error {
	for _, p := range []struct {
		path string
		info os.FileInfo
		mode os.FileMode
	}{{t.root, t.rootIdentity, 0755}, {t.directory, t.directoryIdentity, 0700}, {t.raw, t.rawIdentity, 0600}, {t.stderr.Name(), t.stderrIdentity, 0600}} {
		if e := samePrivateFile(p.path, p.info, p.mode); e != nil {
			return e
		}
	}
	return nil
}

func (t *startupTrace) owned() error {
	if t.child.ProcessState != nil || t.child.Process == nil || t.child.Process.Pid != t.receipt.PID {
		return errors.New("trace child was reaped or ownership changed")
	}
	return t.files()
}

// Match the parent's held file with the child's FD 2. The parent fstat device
// tuple avoids assuming platform-specific dev_t encodings. Stat binds its inode.
// OpenBSD reports the parent's Go-held O_CLOEXEC file as we; exec duplicates
// it into child FD 2 with close-on-exec removed (w). Validate both independently.
func stderrRoute(snapshot traceSnapshot, child, parent int, held *os.File) error {
	st, e := held.Stat()
	if e != nil {
		return e
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("stderr stat type")
	}
	var expected, actual []string
	for _, part := range []struct {
		text    string
		pid, fd int
		dst     *[]string
	}{{snapshot.ParentFiles, parent, int(held.Fd()), &expected}, {snapshot.Observation.Fstat, child, 2, &actual}} {
		for _, line := range strings.Split(part.text, "\n") {
			f := strings.Fields(line)
			if len(f) >= 4 && f[2] == strconv.Itoa(part.pid) && f[3] == strconv.Itoa(part.fd) {
				if *part.dst != nil || len(f) != 9 || !regexp.MustCompile(`^[0-9]+,[0-9]+$`).MatchString(f[4]) || f[6] != "100600" || f[7] != map[bool]string{true: "we", false: "w"}[part.pid == parent] || f[5] != strconv.FormatUint(uint64(s.Ino), 10) {
					return errors.New("stderr descriptor shape/inode/mode/routing disagreement")
				}
				if part.pid == child && (f[0] != "_unbound" || f[1] != "unbound") {
					return errors.New("stderr child credential/command row")
				}
				*part.dst = append([]string(nil), f[4:7]...)
			}
		}
	}
	if expected == nil || actual == nil || strings.Join(expected, " ") != strings.Join(actual, " ") {
		return errors.New("stderr descriptor not linked to held capture")
	}
	return nil
}

func traceThread(text string, pid, parent int) (int, error) {
	f := strings.Fields(text)
	if strings.ContainsAny(text, "\r\n") || len(f) != 3 || f[0] != strconv.Itoa(pid) || f[1] != strconv.Itoa(parent) {
		return 0, errors.New("trace single-thread parent/PID mismatch")
	}
	tid, e := strconv.Atoi(f[2])
	if e != nil || tid <= 0 || tid > 0x7fffffff || strconv.Itoa(tid) != f[2] {
		return 0, errors.New("trace thread identity")
	}
	return tid, nil
}

func (t *startupTrace) snapshot(traced bool) (traceSnapshot, int, error) {
	s, e := t.observe(t.receipt.PID)
	for _, text := range []string{s.Observation.Identity, s.Observation.Command, s.Observation.Pledge, s.Observation.Fstat, s.Threads, s.ParentFiles} {
		if len(text) >= 65536 {
			return s, 0, errors.New("trace metadata byte bound")
		}
	}
	if e != nil {
		return s, 0, e
	}
	fields := strings.Fields(s.Observation.Identity)
	if len(fields) != 14 {
		return s, 0, errors.New("trace identity shape")
	}
	uid, e1 := strconv.Atoi(fields[3])
	gid, e2 := strconv.Atoi(fields[6])
	if e1 != nil || e2 != nil || uid != t.uid || gid != t.gid {
		return s, 0, errors.New("trace credentials")
	}
	flags, e := strconv.ParseUint(strings.TrimPrefix(fields[11], "0x"), 16, 64)
	want := uint64(0)
	if traced {
		want = traceFlags
	}
	if e != nil || flags != want {
		return s, 0, errors.New("trace flags/inheritance disagreement")
	}
	// Reuse the complete untraced ownership/profile/listener checker after the
	// trace flag has independently matched the sole allowed native value.
	copy := s.Observation
	fields[11] = "0"
	copy.Identity = strings.Join(fields, " ")
	if e := checkStartupObservation(copy, t.receipt.PID, os.Getpid(), uid, gid, t.arm, t.root); e != nil {
		return s, 0, e
	}
	if traced {
		before := strings.Fields(t.receipt.Before.Observation.Identity)
		fields[11] = before[11]
		fields[13] = before[13]
		// Scheduling state may vary, but credentials, groups, limits and flags may not.
		if strings.Join(fields, " ") != strings.Join(before, " ") || s.Observation.Command != t.receipt.Before.Observation.Command {
			return s, 0, errors.New("trace profile changed after attachment")
		}
	}
	tid, e := traceThread(s.Threads, t.receipt.PID, os.Getpid())
	if e != nil {
		return s, 0, e
	}
	if e := stderrRoute(s, t.receipt.PID, os.Getpid(), t.stderr); e != nil {
		return s, 0, e
	}
	return s, tid, nil
}

func (t *startupTrace) invoke(args []string) error {
	if t.run == nil {
		return errors.New("trace command runner unavailable")
	}
	r := t.run(args)
	t.receipt.Helpers = append(t.receipt.Helpers, r)
	if strings.Join(r.Args, "\x00") != strings.Join(args, "\x00") || r.PID <= 0 || r.Exit != 0 || !r.Reaped || !r.GroupAbsent || len(r.Stderr) != 0 || r.Error != "" {
		cause := error(nil)
		if r.Error != "" {
			cause = errors.New(r.Error)
		}
		return errors.Join(fmt.Errorf("trace helper failed or cleanup/output unproven: exit=%d reaped=%t absent=%t", r.Exit, r.Reaped, r.GroupAbsent), cause)
	}
	if args[0] == "/usr/bin/ktrace" && len(r.Stdout) != 0 {
		return errors.New("unexpected trace control output")
	}
	if args[0] == "/usr/bin/kdump" {
		t.receipt.Decoded = append([]byte(nil), r.Stdout...)
	}
	return nil
}

func (t *startupTrace) Attach() error {
	if t.receipt.Attempted || t.receipt.Cleared || t.receipt.Error != "" {
		return t.fail(errors.New("trace attachment already attempted or failed"))
	}
	if e := t.owned(); e != nil {
		return t.fail(e)
	}
	s, tid, e := t.snapshot(false)
	t.receipt.Before = s
	if e != nil {
		return t.fail(e)
	}
	st, e := os.Lstat(t.raw)
	if e != nil || st.Size() != 0 {
		return t.fail(errors.New("trace file not initially empty"))
	}
	t.receipt.TID = tid
	t.started = t.now()
	t.lastPoll = t.started
	t.receipt.Attempted = true
	if e := t.invoke([]string{"/usr/bin/ktrace", "-a", "-t", "cui", "-f", t.raw, "-p", strconv.Itoa(t.receipt.PID)}); e != nil {
		return t.fail(e)
	}
	if e := t.Guard(); e != nil {
		return e
	}
	s, after, e := t.snapshot(true)
	t.receipt.Attached = s
	if e == nil && after != tid {
		e = errors.New("trace thread changed")
	}
	t.attachedComplete = e == nil
	return t.fail(e)
}

// The owning supervisor samples Guard between bounded native commands and
// through exit. Serial metadata can delay sampling; this is not a hard cadence.
// Any other failure requires Abort before reaping the child.
func (t *startupTrace) Guard() error {
	if t.receipt.Error != "" {
		return errors.New(t.receipt.Error)
	}
	if e := t.owned(); e != nil {
		return t.fail(e)
	}
	if !t.receipt.Attempted || t.receipt.Cleared {
		return t.fail(errors.New("trace guard outside attached window"))
	}
	return t.windowCheck()
}

func (t *startupTrace) windowCheck() error {
	if e := t.owned(); e != nil {
		return t.fail(e)
	}
	if e := t.windowClockCheck(); e != nil {
		return t.fail(e)
	}
	_, e := readStartupLog(t.stderr.Name())
	if e != nil {
		return t.fail(e)
	}
	raw, e := os.Lstat(t.raw)
	if e != nil || raw.Size() >= traceRawCap {
		return t.fail(errors.Join(e, errors.New("trace raw byte bound")))
	}
	if t.failure != nil && t.failure.Profile == failureRawGuard && raw.Size() >= failureRawThreshold {
		t.failure.ObservedRawBytes = raw.Size()
		t.failure.Triggered = true
		t.failure.Cause = errFailureRawGuard.Error()
		return t.fail(errFailureRawGuard)
	}
	return nil
}

func (t *startupTrace) windowClockCheck() error {
	now := t.now()
	if now.Before(t.lastPoll) || !now.Before(t.started.Add(traceBudget)) {
		return errors.New("trace deadline/clock disagreement")
	}
	if now.Sub(t.lastPoll) >= 100*time.Millisecond {
		t.receipt.Polls++
		t.lastPoll = now
	}
	if t.receipt.Polls >= tracePollCap {
		return errors.New("trace poll bound")
	}
	return nil
}

// Read from a checked inode; retain a bounded prefix on failure without treating
// that prefix as a complete trace. Files are never removed by this adapter.
func traceCapture(path string, expected os.FileInfo, cap int) ([]byte, error) {
	if e := samePrivateFile(path, expected, 0600); e != nil {
		return nil, e
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(opened, expected) {
		return nil, errors.New("trace capture inode changed")
	}
	data, e := io.ReadAll(io.LimitReader(f, int64(cap)))
	if len(data) >= cap {
		return data, errors.Join(e, errors.New("trace capture byte bound"))
	}
	return data, e
}

func (t *startupTrace) clear() error {
	if !t.receipt.Attempted || t.receipt.Cleared {
		return nil
	}
	if e := t.owned(); e != nil {
		return e
	}
	if t.clearAttempts >= 2 {
		return errors.New("trace clear attempts exhausted; cleanup unproven")
	}
	t.clearAttempts++
	e := t.invoke([]string{"/usr/bin/ktrace", "-c", "-f", t.raw})
	if e == nil {
		t.receipt.Cleared = true
	}
	return e
}

func (t *startupTrace) Abort(cause error) startupTraceReceipt {
	if cause == nil {
		cause = errors.New("trace aborted without acceptance")
	}
	t.fail(cause)
	t.fail(t.clear())
	if t.receipt.Raw == nil {
		raw, e := traceCapture(t.raw, t.rawIdentity, traceRawCap)
		t.receipt.Raw = raw
		t.fail(e)
	}
	return t.receipt
}

func (t *startupTrace) Finish() startupTraceReceipt {
	if e := t.Guard(); e != nil {
		return t.Abort(e)
	}
	// Require the child still be reserved by its parent, already terminal. The
	// full trace separately requires exit(0); this observation is not an exit code.
	state, e := startupState(t.receipt.PID)
	if e != nil || !strings.HasPrefix(state, "Z") {
		return t.Abort(errors.Join(e, errors.New("trace finish before owned terminal child")))
	}
	stderr, e := traceCapture(t.stderr.Name(), t.stderrIdentity, udpprobe.MaxControlStderrBytes)
	if e != nil {
		return t.Abort(e)
	}
	if _, e := udpprobe.CheckControlSummary(stderr, t.arm.Mode); e != nil {
		return t.Abort(e)
	}
	raw, e := traceCapture(t.raw, t.rawIdentity, traceRawCap)
	t.receipt.Raw = raw
	if e != nil || len(raw) == 0 {
		return t.Abort(errors.Join(e, errors.New("missing complete raw trace")))
	}
	rawHash := sha256.Sum256(raw)
	t.receipt.RawSHA256 = hex.EncodeToString(rawHash[:])
	if e := t.clear(); e != nil {
		return t.Abort(e)
	}
	e = t.invoke([]string{"/usr/bin/kdump", "-H", "-T", "-n", "-d", "-x", "-m", "128", "-t", "cui", "-f", t.raw})
	if e != nil {
		return t.Abort(e)
	}
	decoded := t.receipt.Decoded
	if len(decoded) == 0 || len(decoded) >= traceTextCap {
		return t.Abort(errors.New("decoded trace byte bound"))
	}
	final, e := traceCapture(t.raw, t.rawIdentity, traceRawCap)
	if e != nil || !bytes.Equal(raw, final) {
		t.receipt.RawAfter = final
		return t.Abort(errors.Join(e, errors.New("raw trace changed after clear/decode")))
	}
	finalLog, e := traceCapture(t.stderr.Name(), t.stderrIdentity, udpprobe.MaxControlStderrBytes)
	if e != nil || !bytes.Equal(stderr, finalLog) {
		return t.Abort(errors.Join(e, errors.New("stderr changed after terminal observation")))
	}
	textHash, logHash := sha256.Sum256(decoded), sha256.Sum256(stderr)
	t.receipt.DecodedSHA256, t.receipt.StderrSHA256 = hex.EncodeToString(textHash[:]), hex.EncodeToString(logHash[:])
	joined, e := udpprobe.CheckControlTrace(decoded, stderr, udpprobe.ControlTraceScope{PID: uint32(t.receipt.PID), TID: uint32(t.receipt.TID), Mode: t.arm.Mode, DecodedSHA256: textHash, StderrSHA256: logHash})
	if e != nil {
		return t.Abort(e)
	}
	if e := traceStderrLifetime(joined.Envelope.Calls); e != nil {
		return t.Abort(e)
	}
	if t.receipt.Error != "" {
		return t.receipt
	}
	if !t.now().Before(t.started.Add(traceBudget)) {
		return t.Abort(errors.New("trace finish deadline"))
	}
	if e := t.owned(); e != nil {
		return t.Abort(e)
	}
	t.receipt.Passed = true
	return t.receipt
}

// Attachment authenticates FD 2's initial routing. No later explicit close or
// replacement of that descriptor may borrow the earlier observation. A new
// process/thread/exec also exceeds this single-child no-query collector scope.
func traceStderrLifetime(calls []udpprobe.TraceCall) error {
	for _, call := range calls {
		args := strings.Split(call.Args, ",")
		number := func(i int) int64 {
			if i >= len(args) {
				return -1
			}
			v, e := strconv.ParseInt(strings.TrimSpace(args[i]), 10, 64)
			if e != nil {
				return -1
			}
			return v
		}
		switch call.Name {
		case "execve", "fork", "vfork", "__tfork":
			return errors.New("trace child execution/thread boundary changed")
		case "close":
			if number(0) == 2 {
				return errors.New("trace stderr descriptor closed")
			}
		case "dup2", "dup3":
			if number(1) == 2 {
				return errors.New("trace stderr descriptor replaced")
			}
		case "closefrom":
			if number(0) >= 0 && number(0) <= 2 {
				return errors.New("trace stderr descriptor closed by range")
			}
		}
	}
	return nil
}

func (t *startupTrace) nativeHelper(args []string) traceHelperReceipt {
	// Fixed argument vectors are built internally by Attach/clear/Finish.
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	cmd.Dir = t.directory
	check := t.windowCheck
	if args[0] == "/usr/bin/ktrace" && args[1] == "-c" {
		check = t.owned
	} // Bounded cleanup still runs after a window failure.
	if args[0] == "/usr/bin/kdump" && t.failureDecoding {
		check = t.failureRetentionCheck
	} // Keep normal retention/deadline guards; do not replay the tripped tiny predicate.
	return runTraceHelper(cmd, filepath.Join(t.directory, fmt.Sprintf("helper-%d.stderr", len(t.receipt.Helpers))), time.Second, check)
}

func runTraceHelper(cmd *exec.Cmd, log string, budget time.Duration, checks ...func() error) traceHelperReceipt {
	r := traceHelperReceipt{Args: append([]string(nil), cmd.Args...), Exit: -1}
	f, e := os.OpenFile(log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		r.Error = e.Error()
		return r
	}
	defer f.Close()
	var output bytes.Buffer
	w := &capped{w: &output, limit: traceTextCap - 1}
	cmd.Stdout = w
	cmd.WaitDelay = time.Second // Close inherited output pipes within the separate reap budget.
	stderrWriter := &capped{w: f, limit: traceHelperCap - 1}
	cmd.Stderr = stderrWriter
	identity, e := f.Stat()
	if e != nil {
		r.Error = e.Error()
		return r
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	guard := func() error {
		st, e := os.Lstat(log)
		if e != nil || st.Size() >= traceHelperCap {
			return errors.Join(e, errors.New("trace helper stderr cap"))
		}
		for _, check := range checks {
			if e := check(); e != nil {
				return e
			}
		}
		return errors.Join(w.failure(), stderrWriter.failure(), samePrivateFile(log, identity, 0600))
	}
	out := startupChild(cmd, log, true, budget, guard, startupState, nil)
	r.PID, r.Exit, r.Reaped, r.GroupAbsent = out.PID, out.Exit, out.Reaped, out.GroupAbsent
	w.mu.Lock()
	r.Stdout = append([]byte(nil), output.Bytes()...)
	w.mu.Unlock()
	r.Stderr = out.Stderr
	r.Error = out.Error
	if e := errors.Join(w.failure(), stderrWriter.failure()); e != nil {
		r.Error = errors.Join(errors.New(r.Error), e).Error()
	}
	return r
}
