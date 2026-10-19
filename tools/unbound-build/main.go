// SPDX-License-Identifier: BSD-3-Clause
// Native private compilation gate. Authentication is provided by the source fixture.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxLog = 8 << 20
const maxTree = 512 << 20
const maxArtifact = 64 << 20

type capped struct {
	mu    sync.Mutex
	w     io.Writer
	n     int
	limit int
	err   error
}

func (w *capped) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	if len(p) > w.limit-w.n {
		w.err = errors.New("command log bound")
		return 0, w.err
	}
	n, err := w.w.Write(p)
	w.n += n
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	w.err = err
	return n, err
}

func (w *capped) failure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func treeBound(root string, total, single int64) error {
	realRoot, e := filepath.EvalSymlinks(root)
	if e != nil {
		return e
	}
	var bytes int64
	entries := 0
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		// During compilation temporary objects may disappear between readdir/stat.
		if errors.Is(err, os.ErrNotExist) && p != root {
			return nil
		}
		if err != nil {
			return err
		}
		entries++
		if entries > 20000 {
			return errors.New("object member bound")
		}
		st, err := d.Info()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		// libtool creates private relative symlinks. They may only resolve inside objects.
		if st.Mode()&os.ModeSymlink != 0 {
			target, e := os.Readlink(p)
			if e != nil {
				return e
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(p), target)
			}
			if !strings.HasPrefix(filepath.Clean(target), root+"/") {
				return errors.New("object symlink escape")
			}
			real, e := filepath.EvalSymlinks(p)
			if e != nil && !errors.Is(e, os.ErrNotExist) || e == nil && !strings.HasPrefix(real, realRoot+"/") {
				return errors.New("object symlink escape")
			}
			return nil
		}
		if st.IsDir() {
			return nil
		}
		if !st.Mode().IsRegular() {
			return errors.New("object special file")
		}
		bytes += st.Size()
		if st.Size() > single || bytes > total {
			return errors.New("object byte bound")
		}
		return nil
	})
}

// Never reap the group leader before group cleanup, so its PID cannot be reused.
// This covers configure/make/compiler descendants, unlike a direct-child watchdog.
func supervise(cmd *exec.Cmd, output io.Writer, root string, budget time.Duration, guards ...func() error) (guarded error) {
	if cmd == nil || cmd.Process != nil || cmd.ProcessState != nil {
		return errors.New("supervisor requires a fresh owned command")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	w := &capped{w: output, limit: maxLog}
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	// The shell retains group ownership until the supervisor closes stdin.
	deadline := time.NewTimer(budget)
	defer deadline.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	// The shell writes a status file then waits for stdin. This keeps the leader alive.
	status := filepath.Join(root, "command.status")
	// Retain diagnostic guards after process cleanup. Separately registered
	// defers ensure their panic/Goexit cannot suppress kill/sole wait.
	defer func() {
		guarded = errors.Join(guarded, w.failure())
		for _, check := range guards {
			guarded = errors.Join(guarded, check())
		}
	}()
	owned := cmd.Process
	defer func() {
		if cmd.Process != owned || cmd.ProcessState != nil || owned.Pid != pid {
			guarded = errors.Join(guarded, errors.New("lost supervisor wait ownership"))
			return
		}
		if e := syscall.Kill(-pid, syscall.SIGKILL); e != nil && !errors.Is(e, syscall.ESRCH) {
			guarded = errors.Join(guarded, e)
		}
		wait := make(chan error, 1)
		go func() { wait <- cmd.Wait() }()
		reaped := false
		select {
		case err := <-wait:
			reaped = cmd.ProcessState != nil
			var exit *exec.ExitError
			if !reaped {
				guarded = errors.Join(guarded, err, errors.New("missing supervisor actual wait state"))
			} else {
				status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
				if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
					guarded = errors.Join(guarded, errors.New("supervisor leader did not retain reservation until cleanup"))
				}
				if err != nil && !errors.As(err, &exit) {
					guarded = errors.Join(guarded, err)
				}
			}
		case <-time.After(5 * time.Second):
			guarded = errors.Join(guarded, errors.New("unproven supervisor reap"))
		}
		until := time.Now().Add(5 * time.Second)
		absent := false
		for reaped {
			if errors.Is(syscall.Kill(-pid, 0), syscall.ESRCH) && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				absent = true
				fmt.Printf("BUILDPROCESS\t%d\tABSENT\n", pid)
				break
			}
			if !time.Now().Before(until) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !absent {
			guarded = errors.Join(guarded, errors.New("build process PID/group absence unproven"))
		}
		if e := os.Remove(status); e != nil && !errors.Is(e, os.ErrNotExist) {
			guarded = errors.Join(guarded, e)
		}
	}()
	for guarded == nil {
		select {
		case <-deadline.C:
			guarded = errors.New("command deadline")
		case <-tick.C:
			if e := w.failure(); e != nil {
				guarded = e
				break
			}
			if e := treeBound(root, maxTree, maxArtifact); e != nil {
				guarded = e
				break
			}
			for _, check := range guards {
				if e := check(); e != nil {
					guarded = e
					break
				}
			}
			if guarded != nil {
				break
			}
			if _, e := os.Stat(status); e == nil {
				f, e := os.Open(status)
				var body []byte
				if e == nil {
					body, e = io.ReadAll(io.LimitReader(f, 33))
					f.Close()
				}
				if e != nil || string(body) != "0\n" {
					guarded = errors.New("native command failed")
				}
				goto finished
			}
		}
	}
finished:
	return guarded
}

// The controller supplies an open pipe which the shell reads only after command
// completion. No untrusted value becomes shell syntax: paths/arguments use "$@".
const shell = `ulimit -f 131072 || exit 1
status=$1
shift
"$@"
result=$?
printf '%s\n' "$result" > "$status.pending"
/bin/mv "$status.pending" "$status"
read -r hold
`

func command(source, objects, lab string, args ...string) (*exec.Cmd, *os.File, error) {
	return commandWithTemp(source, objects, lab, filepath.Join(lab, "tmp"), args...)
}

func commandWithTemp(source, objects, lab, temp string, args ...string) (*exec.Cmd, *os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command("/bin/ksh", append([]string{"-c", shell, "build-command", filepath.Join(objects, "command.status")}, args...)...)
	cmd.Dir = source
	cmd.Env = []string{"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LC_ALL=C", "MAKEOBJDIR=" + objects,
		"BSDSRCDIR=" + filepath.Join(lab, "patched"), "BSDOBJDIR=" + objects, "TMPDIR=" + temp}
	cmd.Stdin = r
	// Close the reader only after Start (exec duplicates it); return the writer
	// to keep the shell blocked. Cmd's Stdin file is closed by the caller.
	return cmd, w, nil
}

func hashFile(path string, limit int64) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return "", errors.New("identity file bound/type")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, limit+1))
	if e != nil || n > limit {
		return "", errors.New("identity read bound")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type input struct {
	Path  string `json:"path"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func inputs(roots []string) ([]input, error) {
	rows := []input{}
	var total int64
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if d.IsDir() {
				return nil
			}
			if len(rows) >= 20000 {
				return errors.New("input member bound")
			}
			st, e := d.Info()
			if e != nil {
				return e
			}
			if st.Mode()&os.ModeSymlink != 0 {
				target, e := os.Readlink(p)
				if e != nil {
					return e
				}
				rows = append(rows, input{p, "symlink", target})
				return nil
			}
			total += st.Size()
			if total > 512<<20 {
				return errors.New("input total bound")
			}
			h, e := hashFile(p, 128<<20)
			if e != nil {
				return e
			}
			rows = append(rows, input{p, "file", h})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func run(lab string) error {
	return runBuild(lab, false)
}

func runBuild(lab string, diagnostic bool) error {
	if runtime.GOOS != "openbsd" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return errors.New("native OpenBSD root fixture only")
	}
	if !regexp.MustCompile(`^/var/dns-lab-source\.[a-zA-Z0-9]{8}$`).MatchString(lab) {
		return errors.New("private lab path")
	}
	st, e := os.Lstat(lab)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode().Perm() != 0700 || !ok || owner.Uid != 0 {
		return errors.New("private lab directory")
	}
	paths := layout(lab, diagnostic)
	source := paths.source
	var check func() error
	if diagnostic {
		check, e = prepareDiagnostic(lab)
		if e != nil {
			return e
		}
	}
	for name, want := range map[string]string{"Makefile.bsd-wrapper": "1e700b70c35b99122ec2e0898612fa68e4f6132f1c534ac8b2a54458ab2ebff9", "configure": "5f7635d4f03ac9b1bae63881b119bb146b93149aa12b04580f7a2f3e3ceb2216"} {
		h, e := hashFile(filepath.Join(source, name), maxArtifact)
		if e != nil || h != want {
			return errors.New("build entrypoint identity")
		}
	}
	objects := paths.objects
	for _, p := range []string{objects, paths.temp} {
		if e := os.Mkdir(p, 0700); e != nil {
			return e
		}
	}
	// A conservative superset identifies supplied headers/rules/static inputs;
	// it is not an assertion that every inventoried file was read by the compiler.
	roots := []string{"/usr/include", "/usr/share/mk", "/usr/lib/clang", "/usr/lib/libc.a", "/usr/lib/libssl.a", "/usr/lib/libcrypto.a", "/usr/lib/libevent.a", "/usr/lib/libexpat.a", "/usr/lib/crt0.o", "/usr/lib/crtbegin.o", "/usr/lib/crtend.o"}
	if _, e := os.Stat("/etc/mk.conf"); e == nil {
		return errors.New("unexpected native make overrides")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	before, e := inputs(roots)
	if e != nil {
		return e
	}
	b, e := json.Marshal(before)
	if e != nil {
		return e
	}
	if e = os.WriteFile(filepath.Join(lab, paths.prefix+"build-inputs.json"), append(b, '\n'), 0600); e != nil {
		return e
	}
	// OpenBSD make -V prints raw recursive values. An unchanged wrapper inclusion
	// plus immediate assignments records expanded effective flags without changing
	// the build entrypoint or injecting extra options into recursive make.
	flagsFile := filepath.Join(lab, paths.prefix+"flags.mk")
	flagsBody := fmt.Sprintf(".include \"%s/Makefile.bsd-wrapper\"\n", source)
	// Recipe expansion treats undefined optional flags as empty. Immediate
	// assignment instead preserves their literal placeholders on OpenBSD make.
	// Define them only in this receipt inclusion, not in the actual build command.
	flagsBody += ".ifndef DEBUG\nDEBUG=\n.endif\n.ifndef COPTS\nCOPTS=\n.endif\n"
	for _, v := range []string{"CC", "CFLAGS", "COPTS", "LDFLAGS", "CONFIGURE_OPTS_UNBOUND", ".CURDIR", ".OBJDIR"} {
		flagsBody += fmt.Sprintf("DNSLAB%s:= ${%s}\n", strings.ReplaceAll(v, ".", "_"), v)
	}
	if e = os.WriteFile(flagsFile, []byte(flagsBody), 0600); e != nil {
		return e
	}
	steps := []struct {
		name   string
		args   []string
		budget time.Duration
	}{
		{"build-flags.log", []string{"/usr/bin/make", "-f", flagsFile, "-V", "DNSLABCC", "-V", "DNSLABCFLAGS", "-V", "DNSLABCOPTS", "-V", "DNSLABLDFLAGS", "-V", "DNSLABCONFIGURE_OPTS_UNBOUND", "-V", "DNSLAB_CURDIR", "-V", "DNSLAB_OBJDIR"}, 30 * time.Second},
		{"compiler.log", []string{"/usr/bin/cc", "-v"}, 30 * time.Second},
		{"linker.log", []string{"/usr/bin/ld", "-v"}, 30 * time.Second},
		{"build.log", []string{"/usr/bin/make", "-f", "Makefile.bsd-wrapper", "all"}, 3600 * time.Second},
		{"stock-version.log", []string{"/usr/sbin/unbound", "-V"}, 30 * time.Second},
		{"rebuilt-version.log", []string{filepath.Join(objects, "unbound"), "-V"}, 30 * time.Second},
		{"stock-ldd.log", []string{"/usr/bin/ldd", "/usr/sbin/unbound", "/usr/sbin/unbound-checkconf", "/usr/sbin/unbound-control"}, 30 * time.Second},
		{"rebuilt-ldd.log", []string{"/usr/bin/ldd", filepath.Join(objects, "unbound"), filepath.Join(objects, "unbound-checkconf"), filepath.Join(objects, "unbound-control")}, 30 * time.Second},
	}
	if diagnostic {
		steps = append(steps, struct {
			name   string
			args   []string
			budget time.Duration
		}{
			"header-limits.log", []string{"/usr/bin/cc", "-x", "c", "-E", "-dM", "-include", "sys/types.h", "-include", "sys/ktrace.h", "/dev/null"}, 30 * time.Second})
	}
	for _, step := range steps {
		p := filepath.Join(lab, paths.prefix+step.name)
		st, e := os.Lstat(p)
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			return errors.New("private log type/mode")
		}
		f, e := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0600)
		if e != nil {
			return e
		}
		if check != nil {
			if e := check(); e != nil {
				f.Close()
				return e
			}
		}
		cmd, hold, e := commandWithTemp(source, objects, lab, paths.temp, step.args...)
		if e != nil {
			f.Close()
			return e
		}
		e = supervise(cmd, f, objects, step.budget)
		hold.Close()
		cmd.Stdin.(*os.File).Close()
		f.Close()
		if check != nil {
			e = errors.Join(e, check())
		}
		if e != nil {
			return fmt.Errorf("%s: %w", step.name, e)
		}
	}
	if e = treeBound(objects, maxTree, maxArtifact); e != nil {
		return e
	}
	after, e := inputs(roots)
	if e != nil {
		return e
	}
	a, e := json.Marshal(after)
	if e != nil {
		return e
	}
	if string(a) != string(b) {
		return errors.New("native build inputs changed")
	}
	return nil
}
func main() {
	if len(os.Args) >= 2 && os.Args[1] == bootstrapChildFlag {
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "invalid fixed bootstrap child vector")
			os.Exit(1)
		}
		if e := bootstrapSelfChildNative(bootstrapMode(os.Args[2])); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--check-startup-failure" {
		if e := startupFailureReplayMain(); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && (os.Args[1] == "--startup-interruption" || os.Args[1] == "--startup-raw-guard") {
		profile := failureInterruption
		if os.Args[1] == "--startup-raw-guard" {
			profile = failureRawGuard
		}
		if e := failureStartupMain(os.Args[2], os.Args[3], profile); e != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--check-startup-traces" {
		if e := startupReplayMain(); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "--traced-startup" {
		if e := tracedStartupMain(os.Args[2], os.Args[3]); e != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "--startup" {
		if e := startupMain(os.Args[2], os.Args[3]); e != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--diagnostic" {
		if e := runBuild(os.Args[2], true); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "--serve" {
		if e := runServing(os.Args[2], os.Args[3]); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: unbound-build PRIVATE_LAB")
		os.Exit(1)
	}
	if e := run(os.Args[1]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
