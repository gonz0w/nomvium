// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	researchpatch "github.com/gonz0w/nomvium/tools/research-patch"
	udpprobe "github.com/gonz0w/nomvium/tools/udp-probe-record"
)

type startupArm struct {
	Name, Binary, Value string
	Present, Invalid    bool
	Mode                udpprobe.Mode
}

func startupArms(lab string) []startupArm {
	diagnostic := lab + "/diagnostic-objects/unbound"
	return []startupArm{
		{Name: "stock", Binary: "/usr/sbin/unbound"},
		{Name: "unchanged", Binary: lab + "/objects/unbound"},
		{Name: "default", Binary: diagnostic, Mode: udpprobe.Disabled},
		{Name: "off", Binary: diagnostic, Present: true, Value: "off", Mode: udpprobe.Disabled},
		{Name: "on", Binary: diagnostic, Present: true, Value: "on", Mode: udpprobe.Enabled},
		{Name: "empty", Binary: diagnostic, Present: true, Invalid: true},
		{Name: "case", Binary: diagnostic, Present: true, Value: "ON", Invalid: true},
		{Name: "invalid", Binary: diagnostic, Present: true, Value: "invalid", Invalid: true},
	}
}

func startupConfig(root string) []byte {
	return []byte(fmt.Sprintf(`server:
    interface: 127.0.0.1@15359
    interface: ::1@15359
    num-threads: 1
    username: "_unbound"
    chroot: ""
    directory: "%s/daemon"
    pidfile: ""
    do-daemonize: no
    use-syslog: no
    logfile: ""
    verbosity: 1
    statistics-interval: 0
    module-config: "validator iterator"
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.1/32 allow
    access-control: ::1/128 allow
    local-zone: "." refuse
remote-control:
    control-enable: no
`, root))
}

func startupCommand(arm startupArm, root string, stderr *os.File) *exec.Cmd {
	cmd := exec.Command(arm.Binary, "-d", "-c", root+"/daemon/unbound.conf")
	cmd.Dir = root
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	if arm.Present {
		cmd.Env = append(cmd.Env, "NOMVIUM_UDP_PROBE="+arm.Value)
	}
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

type startupObservation struct {
	Identity, Command, Pledge, Fstat string
}

type startupResult struct {
	Name                         string
	PID, Exit, GroupSignalErrno  int
	Signal                       int `json:",omitempty"` // Actual WaitStatus, never inferred from Exit == -1.
	Present                      bool
	Value, ExecutableSHA256      string
	Started, Reaped, GroupAbsent bool
	Observation                  startupObservation
	Stderr                       []byte
	Error                        string
}

type startupReceipt struct {
	Schema, Parent, UID, GID int
	Lab, Root                string
	FDSoft, FDHard           uint64
	Config                   []byte
	Executables              map[string]string
	Arms                     []startupResult
	Traces                   []startupTraceReceipt      `json:",omitempty"`
	Failure                  *startupFailureObservation `json:",omitempty"`
	DaemonPathAbsent         bool
	Error                    string
}

// Fixed metadata commands have their own bounded output and deadline. They do
// not share the resolver's session; no command text is derived from DNS input.
func startupMetadata(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C"}
	var b bytes.Buffer
	w := &capped{w: &b, limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	return strings.TrimSpace(b.String()), errors.Join(err, ctx.Err(), w.failure())
}

func startupState(pid int) (string, error) {
	return startupMetadata("/bin/ps", "-p", strconv.Itoa(pid), "-o", "state=")
}

func startupObserve(pid int) (startupObservation, error) {
	var out startupObservation
	var err error
	id := strconv.Itoa(pid)
	out.Identity, err = startupMetadata("/bin/ps", "-ww", "-p", id, "-o", "pid=,ppid=,pgid=,ruid=,uid=,svuid=,rgid=,gid=,svgid=,supgid=,procflags=,ktrace=,lim=,state=")
	if err == nil {
		out.Command, err = startupMetadata("/bin/ps", "-ww", "-p", id, "-o", "command=")
	}
	if err == nil {
		out.Pledge, err = startupMetadata("/bin/ps", "-p", id, "-o", "pledge=")
	}
	if err == nil {
		out.Fstat, err = startupMetadata("/usr/bin/fstat", "-n", "-p", id)
	}
	return out, err
}

// Callbacks run serially while the direct leader remains unreaped. Failed
// callbacks abort collection before final group cleanup; none run after Wait.
type startupLifecycle struct {
	Started  func() error
	Terminal func() error
	Abort    func(error) error
}

// The observer must identify a zombie without reaping. No Wait goroutine starts
// until the final group signal: the owned leader reserves its PID/session even
// after exit. Post-Wait operations observe absence only and never send a signal.
func startupChild(cmd *exec.Cmd, log string, invalid bool, budget time.Duration, guard func() error, state func(int) (string, error), ready func(int) (bool, startupObservation, error), lifecycle ...startupLifecycle) (out startupResult) {
	out.Exit = -1
	if len(lifecycle) > 1 {
		out.Error = "ambiguous startup lifecycle"
		return out
	}
	if cmd == nil || cmd.Process != nil || cmd.ProcessState != nil || cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setsid || guard == nil || state == nil || (!invalid && ready == nil) {
		out.Error = "startup requires an unstarted owned session and observers"
		return out
	}
	var hooks startupLifecycle
	if len(lifecycle) == 1 {
		hooks = lifecycle[0]
	}
	if err := cmd.Start(); err != nil {
		out.Error = err.Error()
		return out
	}
	out.PID = cmd.Process.Pid
	owned := cmd.Process
	var failure error
	terminal := false
	bodyReturned := false
	// Register callback-free process cleanup before any fallible callback. A
	// callback may panic or call runtime.Goexit (including testing.T.Fatal); each
	// separately registered defer still runs. Final retention/guards run last.
	defer func() {
		data, err := readStartupLog(log)
		out.Stderr = data
		failure = errors.Join(failure, err, guard())
		if failure != nil {
			out.Error = failure.Error()
		}
	}()
	defer func() {
		if cmd.Process != owned || cmd.ProcessState != nil || owned.Pid != out.PID {
			failure = errors.Join(failure, errors.New("lost exclusive startup wait ownership; cleanup cannot mutate PID"))
			return
		}
		// Always complete session cleanup while the leader is still unreaped.
		e := syscall.Kill(-out.PID, syscall.SIGKILL)
		var signalErr syscall.Errno
		if errors.As(e, &signalErr) {
			out.GroupSignalErrno = int(signalErr)
		}
		wait := make(chan error, 1)
		go func() { wait <- cmd.Wait() }()
		select {
		case err := <-wait:
			out.Reaped = cmd.ProcessState != nil
			if !out.Reaped {
				failure = errors.Join(failure, err, errors.New("missing actual child wait state"))
				break
			}
			out.Exit = cmd.ProcessState.ExitCode()
			if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
				if status.Signaled() {
					out.Signal = int(status.Signal())
				}
			} else {
				failure = errors.Join(failure, errors.New("missing actual child wait status"))
			}
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				failure = errors.Join(failure, err)
			}
		case <-time.After(5 * time.Second):
			failure = errors.Join(failure, errors.New("unproven child reap"))
		}
		until := time.Now().Add(2 * time.Second)
		for out.Reaped {
			if errors.Is(syscall.Kill(-out.PID, 0), syscall.ESRCH) && errors.Is(syscall.Kill(out.PID, 0), syscall.ESRCH) {
				out.GroupAbsent = true
				break
			}
			if time.Now().After(until) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !out.GroupAbsent {
			failure = errors.Join(failure, errors.New("unproven process group absence"))
		}
		// Darwin may reject a group signal whose only member is an exited
		// unreaped leader. Preserve that errno; admit only a witnessed terminal
		// child with independently absent PID/group after completed Wait. Other
		// permission errors and every unknown cleanup remain failures.
		if e != nil && !errors.Is(e, syscall.ESRCH) && !(terminal && out.Reaped && out.GroupAbsent && errors.Is(e, syscall.EPERM)) {
			failure = errors.Join(failure, e)
		}
	}()
	defer func() {
		if !bodyReturned {
			failure = errors.Join(failure, errors.New("startup lifecycle interrupted"))
		}
		if failure != nil && hooks.Abort != nil {
			failure = errors.Join(failure, hooks.Abort(failure))
		}
	}()
	// A separate body scope distinguishes an ordinary return from panic/Goexit.
	func() {
		deadline := time.Now().Add(budget)
		for {
			if failure = guard(); failure != nil {
				return
			}
			if time.Now().After(deadline) {
				failure = errors.New("startup or shutdown deadline")
				return
			}
			s, err := state(out.PID)
			if err != nil || s == "" {
				failure = errors.Join(err, errors.New("missing owned child state"))
				return
			}
			if strings.HasPrefix(s, "Z") {
				terminal = true
				if !invalid && !out.Started {
					failure = errors.New("exit before observed startup")
				}
				if failure == nil && hooks.Terminal != nil {
					failure = hooks.Terminal()
				}
				return
			}
			if !invalid && !out.Started {
				var ok bool
				ok, out.Observation, err = ready(out.PID)
				if err != nil {
					failure = err
					return
				}
				if ok {
					if time.Now().After(deadline) {
						failure = errors.New("startup observation deadline")
						return
					}
					out.Started = true
					if hooks.Started != nil {
						if failure = hooks.Started(); failure != nil {
							return
						}
					}
					// The child is still unreaped. Exact session/parent identity is
					// checked by ready before this first and only orderly signal.
					if cmd.Process != owned || cmd.ProcessState != nil || owned.Pid != out.PID {
						failure = errors.New("lost exclusive startup wait ownership")
						return
					}
					if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
						failure = err
						return
					}
					deadline = time.Now().Add(budget)
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	bodyReturned = true
	return out
}

func readStartupLog(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() >= udpprobe.MaxControlStderrBytes {
		return nil, errors.Join(err, errors.New("stderr identity or byte bound"))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("stderr namespace changed")
	}
	data, err := io.ReadAll(io.LimitReader(f, udpprobe.MaxControlStderrBytes))
	if len(data) >= udpprobe.MaxControlStderrBytes {
		return nil, errors.New("stderr read byte bound")
	}
	return data, err
}

func checkStartupObservation(o startupObservation, pid, parent, uid, gid int, arm startupArm, root string) error {
	f := strings.Fields(o.Identity)
	if len(f) != 14 || f[0] != strconv.Itoa(pid) || f[1] != strconv.Itoa(parent) || f[2] != strconv.Itoa(pid) || o.Command != strings.Join(startupCommand(arm, root, nil).Args, " ") || o.Pledge != "" {
		return errors.New("startup ownership/command/profile mismatch")
	}
	for i, n := range []int{uid, uid, uid, gid, gid, gid, gid} {
		if f[i+3] != strconv.Itoa(n) {
			return errors.New("startup credentials/groups mismatch")
		}
	}
	flags, e1 := strconv.ParseUint(strings.TrimPrefix(f[10], "0x"), 16, 64)
	trace, e2 := strconv.ParseUint(strings.TrimPrefix(f[11], "0x"), 16, 64)
	if e1 != nil || e2 != nil || flags&(0x100000|0x1000000|0x200|0x40000) != 0 || trace != 0 || strings.HasPrefix(f[13], "Z") {
		return errors.New("unexpected confinement/tracing/state")
	}
	return checkStartupListeners(o.Fstat, pid)
}

// OpenBSD fstat attaches the socket marker to the decimal FD ("3*").
// UDP rows have eight fields; TCP adds a PCB pointer before the endpoint.
func checkStartupListeners(snapshot string, pid int) error {
	expected := map[string]bool{
		"udp@127.0.0.1:15359": false, "tcp@127.0.0.1:15359": false,
		"udp@[::1]:15359": false, "tcp@[::1]:15359": false,
	}
	descriptors := map[string]bool{}
	fd := regexp.MustCompile(`^[0-9]+\*$`)
	pointer := regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	for _, line := range strings.Split(snapshot, "\n") {
		if !strings.Contains(line, " internet") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 8 || f[0] != "_unbound" || f[1] != "unbound" || f[2] != strconv.Itoa(pid) || !fd.MatchString(f[3]) || descriptors[f[3]] {
			return errors.New("fstat ownership/descriptor disagreement")
		}
		protocol := f[6]
		if (protocol == "udp" && (len(f) != 8 || f[5] != "dgram")) || (protocol == "tcp" && (len(f) != 9 || f[5] != "stream" || !pointer.MatchString(f[7]))) || (protocol != "udp" && protocol != "tcp") {
			return errors.New("fstat socket shape disagreement")
		}
		address := f[len(f)-1]
		family := "internet"
		if strings.HasPrefix(address, "[") {
			family = "internet6"
		}
		key := protocol + "@" + address
		seen, exists := expected[key]
		if !exists || seen || f[4] != family {
			return errors.New("unexpected/duplicate loopback listener")
		}
		expected[key], descriptors[f[3]] = true, true
	}
	for _, seen := range expected {
		if !seen {
			return errors.New("missing owned loopback listener")
		}
	}
	return nil
}

func runStartup(lab, root string) (startupReceipt, error) {
	return runStartupProfile(lab, root, false)
}

func runStartupProfile(lab, root string, traced bool) (receipt startupReceipt, failure error) {
	return runStartupControls(lab, root, traced, "")
}

func startupControlArms(lab string, traced bool, profile startupFailureProfile) ([]startupArm, error) {
	arms := startupArms(lab)
	if profile != "" {
		if !traced || profile != failureInterruption && profile != failureRawGuard {
			return nil, errors.New("fixed failure profile requires traced controls")
		}
		i := 0
		if profile == failureRawGuard {
			i = 1
		}
		return append(arms, tracedStartupArms(lab)[i]), nil
	}
	if traced {
		arms = append(arms, tracedStartupArms(lab)...)
	}
	return arms, nil
}

func runStartupControls(lab, root string, traced bool, profile startupFailureProfile) (receipt startupReceipt, failure error) {
	receipt = startupReceipt{Schema: 1, Parent: os.Getpid(), Lab: lab, Root: root, Executables: map[string]string{}}
	defer func() {
		if failure != nil {
			receipt.Error = failure.Error()
		}
	}()
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return receipt, errors.New("native OpenBSD root fixture only")
	}
	for _, p := range []struct {
		path, pattern string
		mode          os.FileMode
	}{
		{lab, `^/var/dns-lab-source\.[a-zA-Z0-9]{8}$`, 0700},
		{root, `^/var/dns-lab-startup\.[a-zA-Z0-9]{8}$`, 0755},
	} {
		st, e := os.Lstat(p.path)
		if e != nil {
			return receipt, e
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !regexp.MustCompile(p.pattern).MatchString(p.path) || !st.IsDir() || st.Mode().Perm() != p.mode || !ok || owner.Uid != 0 {
			return receipt, errors.New("startup namespace identity")
		}
	}
	u, e := user.Lookup("_unbound")
	if e != nil {
		return receipt, e
	}
	receipt.UID, e = strconv.Atoi(u.Uid)
	if e != nil {
		return receipt, e
	}
	receipt.GID, e = strconv.Atoi(u.Gid)
	if e != nil {
		return receipt, e
	}
	var limit syscall.Rlimit
	// Set both limits explicitly. Go otherwise restores its original soft limit
	// in exec children, so a parent Getrlimit alone would misstate inheritance.
	limit.Cur, limit.Max = 6144, 6144
	if e := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); e != nil {
		return receipt, e
	}
	if e := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); e != nil {
		return receipt, e
	}
	receipt.FDSoft, receipt.FDHard = limit.Cur, limit.Max
	boundary, e := os.Lstat(root)
	if e != nil {
		return receipt, e
	}
	check := func() error {
		now, e := os.Lstat(root)
		if e != nil || !os.SameFile(boundary, now) || now.Mode().Perm() != 0755 {
			return errors.New("startup namespace changed")
		}
		for p, expected := range receipt.Executables {
			st, e := os.Lstat(p)
			if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
				return errors.New("startup executable namespace drift")
			}
			if h, e := hashFile(p, maxArtifact); e != nil || h != expected {
				return errors.New("startup executable drift")
			}
		}
		r, e := os.OpenRoot(lab)
		if e != nil {
			return e
		}
		defer r.Close()
		if e := researchpatch.VerifyTree(r, "patched/usr.sbin/unbound", diagnosticOriginal); e != nil {
			return e
		}
		return researchpatch.VerifyTree(r, "diagnostic", diagnosticCandidate)
	}
	if e := check(); e != nil {
		return receipt, e
	}
	for _, dir := range []string{"/usr/sbin", lab + "/objects", lab + "/diagnostic-objects"} {
		for _, name := range []string{"unbound", "unbound-checkconf", "unbound-control"} {
			p := dir + "/" + name
			st, e := os.Lstat(p)
			if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
				return receipt, errors.New("startup executable identity")
			}
			h, e := hashFile(p, maxArtifact)
			if e != nil {
				return receipt, e
			}
			receipt.Executables[p] = h
		}
	}
	daemon := root + "/daemon"
	if e := os.Mkdir(daemon, 0700); e != nil {
		return receipt, e
	}
	defer func() {
		if e := os.RemoveAll(daemon); e != nil {
			failure = errors.Join(failure, e)
		}
		_, e := os.Lstat(daemon)
		receipt.DaemonPathAbsent = errors.Is(e, os.ErrNotExist)
		if !receipt.DaemonPathAbsent {
			failure = errors.Join(failure, errors.New("startup daemon path remains"))
		}
	}()
	if e := os.Chown(daemon, receipt.UID, receipt.GID); e != nil {
		return receipt, e
	}
	receipt.Config = startupConfig(root)
	config := daemon + "/unbound.conf"
	if e := os.WriteFile(config, receipt.Config, 0644); e != nil {
		return receipt, e
	}
	arms, e := startupControlArms(lab, traced, profile)
	if e != nil {
		return receipt, e
	}
	for _, arm := range arms {
		if e := check(); e != nil {
			return receipt, e
		}
		log := root + "/" + arm.Name + ".stderr"
		f, e := os.OpenFile(log, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return receipt, e
		}
		cmd := startupCommand(arm, root, f)
		control := &startupTraceControl{Mode: arm.Mode}
		guard := func() error {
			if control.collector != nil && !control.collected {
				if e := control.collector.Guard(); e != nil {
					return e
				}
			}
			if _, e := readStartupLog(log); e != nil {
				return e
			}
			data, e := readStartupLog(config)
			if e != nil || !bytes.Equal(data, receipt.Config) {
				return errors.New("startup configuration drift")
			}
			return nil
		}
		ready := func(pid int) (bool, startupObservation, error) {
			data, e := readStartupLog(log)
			if e != nil || !bytes.Contains(data, []byte("start of service (unbound 1.26.1)")) {
				return false, startupObservation{}, e
			}
			o, e := startupObserve(pid)
			if e == nil {
				e = checkStartupObservation(o, pid, receipt.Parent, receipt.UID, receipt.GID, arm, root)
			}
			return e == nil, o, e
		}
		hooks := startupLifecycle{}
		if strings.HasPrefix(arm.Name, "traced-") {
			hooks = control.hooks(cmd, profile, func() (*startupTrace, error) { return nativeStartupTrace(cmd, arm, root, f) })
		}
		out := startupChild(cmd, log, arm.Invalid, 10*time.Second, guard, startupState, ready, hooks)
		if strings.HasPrefix(arm.Name, "traced-") {
			receipt.Traces = append(receipt.Traces, control.trace)
			receipt.Failure = control.failure
		}
		if e := f.Close(); e != nil {
			out.Error = errors.Join(errors.New(out.Error), e).Error()
		}
		out.Name, out.Present, out.Value, out.ExecutableSHA256 = arm.Name, arm.Present, arm.Value, receipt.Executables[arm.Binary]
		if out.Error == "" {
			if arm.Invalid {
				pattern := fmt.Sprintf(`^\[[0-9]+\] unbound\[%d:0\] fatal error: invalid NOMVIUM_UDP_PROBE: expected off or on\n$`, out.PID)
				if out.Started || out.Exit != 1 || !regexp.MustCompile(pattern).Match(out.Stderr) {
					out.Error = "invalid-mode rejection disagreement"
				}
			} else if out.Exit != 0 || !out.Started {
				out.Error = "non-orderly valid startup/exit"
			} else if arm.Mode == 0 {
				if bytes.Contains(out.Stderr, []byte("NV_UDP_")) {
					out.Error = "unexpected stock/control summary"
				}
			} else if _, e := udpprobe.CheckControlSummary(out.Stderr, arm.Mode); e != nil {
				out.Error = e.Error()
			}
		}
		receipt.Arms = append(receipt.Arms, out)
		if out.Error != "" {
			if profile != "" {
				return receipt, errors.Join(errors.New(out.Error), check())
			}
			return receipt, errors.New(out.Error)
		}
		if e := check(); e != nil {
			return receipt, e
		}
	}
	return receipt, check()
}

func startupMain(lab, root string) error {
	r, e := runStartup(lab, root)
	return errors.Join(e, json.NewEncoder(os.Stdout).Encode(r))
}

func tracedStartupArms(lab string) []startupArm {
	a := startupArms(lab)
	off, on := a[3], a[4]
	off.Name, on.Name = "traced-off", "traced-on"
	return []startupArm{off, on}
}

func tracedStartupMain(lab, root string) error {
	r, e := runStartupProfile(lab, root, true)
	return errors.Join(e, json.NewEncoder(os.Stdout).Encode(r))
}

func failureStartupMain(lab, root string, profile startupFailureProfile) error {
	r, e := runStartupControls(lab, root, true, profile)
	// No intended or accidental failure can return success through this CLI.
	return errors.Join(e, errors.New("startup failure fixture remains failed"), json.NewEncoder(os.Stdout).Encode(r))
}
