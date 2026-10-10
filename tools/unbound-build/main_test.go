// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLogCapRetainsPriorOutput(t *testing.T) {
	var b bytes.Buffer
	w := &capped{w: &b, limit: 5}
	if _, e := w.Write([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	if _, e := w.Write([]byte("def")); e == nil {
		t.Fatal("overflow accepted")
	}
	if b.String() != "abc" {
		t.Fatal("original diagnostics changed")
	}
}
func TestObjectBoundsAndEscapes(t *testing.T) {
	r := t.TempDir()
	if e := os.WriteFile(filepath.Join(r, "object"), []byte("12345"), 0600); e != nil {
		t.Fatal(e)
	}
	if treeBound(r, 10, 4) == nil || treeBound(r, 4, 10) == nil {
		t.Fatal("byte bound accepted")
	}
	if e := os.Symlink("/tmp", filepath.Join(r, "escape")); e != nil {
		t.Fatal(e)
	}
	if treeBound(r, 10, 10) == nil {
		t.Fatal("link escape accepted")
	}
	if e := os.Remove(filepath.Join(r, "escape")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("object", filepath.Join(r, "private")); e != nil {
		t.Fatal(e)
	}
	if e := treeBound(r, 10, 10); e != nil {
		t.Fatal(e)
	}
}
func supervised(t *testing.T, body string, budget time.Duration) (string, error) {
	t.Helper()
	r := t.TempDir()
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	// Host behavioral fixture only: the production runner selects native ksh/make.
	cmd := exec.Command("/bin/sh", "-c", body, "fixture", filepath.Join(r, "command.status"))
	cmd.Stdin = read
	var log bytes.Buffer
	e = supervise(cmd, &log, r, budget)
	return log.String(), e
}
func TestCompletionKillsOwnedDescendants(t *testing.T) {
	text, e := supervised(t, `sleep 30 &
printf 'retained\n'
printf '0\n' > "$1"
read -r hold`, 3*time.Second)
	if e != nil || text != "retained\n" {
		t.Fatalf("%q %v", text, e)
	}
}
func TestFailureAndDeadlineRetainDiagnostics(t *testing.T) {
	for _, body := range []string{`printf 'failed\n'; printf '1\n' > "$1"; read -r hold`, `printf 'failed\n'; sleep 30`} {
		text, e := supervised(t, body, 1500*time.Millisecond)
		if e == nil || text != "failed\n" {
			t.Fatalf("%q %v", text, e)
		}
	}
}
func TestIdentityRejectsSpecialAndOversize(t *testing.T) {
	r := t.TempDir()
	p := filepath.Join(r, "public")
	if e := os.WriteFile(p, []byte("public"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := hashFile(p, 5); e == nil {
		t.Fatal("oversize accepted")
	}
	if _, e := hashFile(r, 100); e == nil {
		t.Fatal("directory accepted")
	}
	rows, e := inputs([]string{r})
	if e != nil || len(rows) != 1 || len(rows[0].Value) != 64 {
		t.Fatalf("%v %v", rows, e)
	}
}
func TestScrubbedEnvironmentAndLiteralArguments(t *testing.T) {
	cmd, hold, e := command("/source", "/objects", "/lab", "/usr/bin/make", "literal;$(touch nope)")
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Close()
	defer cmd.Stdin.(*os.File).Close()
	if strings.Contains(strings.Join(cmd.Env, "\n"), "LD_PRELOAD") || len(cmd.Env) != 6 {
		t.Fatal(cmd.Env)
	}
	if cmd.Args[len(cmd.Args)-1] != "literal;$(touch nope)" || cmd.Dir != "/source" {
		t.Fatal(cmd.Args)
	}
}
func TestWriterFailurePropagates(t *testing.T) {
	w := &capped{w: brokenWriter{}, limit: 10}
	if _, e := w.Write([]byte("x")); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatal(e)
	}
}

func TestSuccessfulStatusCannotHideDiagnosticWriterFailure(t *testing.T) {
	r := t.TempDir()
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	cmd := exec.Command("/bin/sh", "-c", `printf 'diagnostic\n'; printf '0\n' > "$1"; read -r hold`, "fixture", filepath.Join(r, "command.status"))
	cmd.Stdin = read
	if e := supervise(cmd, brokenWriter{}, r, 2*time.Second); !errors.Is(e, io.ErrClosedPipe) {
		t.Fatalf("successful status hid writer failure: %v", e)
	}
}

func TestLogBoundFailureIsLatched(t *testing.T) {
	var b bytes.Buffer
	w := &capped{w: &b, limit: 3}
	if _, e := w.Write([]byte("1234")); e == nil {
		t.Fatal("overflow accepted")
	}
	if w.failure() == nil {
		t.Fatal("bound not retained")
	}
	if _, e := w.Write([]byte("1")); e == nil || b.Len() != 0 {
		t.Fatal("writes resumed after guard")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func FuzzCappedDiagnostics(f *testing.F) {
	f.Add([]byte("compiler diagnostic"), uint16(8))
	f.Add([]byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, body []byte, size uint16) {
		if len(body) > 1<<20 {
			t.Skip()
		}
		var b bytes.Buffer
		w := &capped{w: &b, limit: int(size)}
		for start := 0; start < len(body); {
			end := min(start+17, len(body))
			_, e := w.Write(body[start:end])
			if e != nil {
				break
			}
			start = end
		}
		if b.Len() > int(size) || w.n != b.Len() || !bytes.HasPrefix(body, b.Bytes()) {
			t.Fatal("diagnostic bound/content drift")
		}
	})
}

func TestServingBoundsRejectEscapesAndUnexpectedSockets(t *testing.T) {
	// t.TempDir's test-name prefix can exceed macOS's Unix socket path bound.
	root, err := os.MkdirTemp("", "nvs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if e := os.WriteFile(filepath.Join(root, "log"), []byte("12345"), 0600); e != nil {
		t.Fatal(e)
	}
	if servingBound(root, 4, 10) == nil || servingBound(root, 10, 4) == nil {
		t.Fatal("serving byte bounds accepted")
	}
	if e := os.Symlink("log", filepath.Join(root, "link")); e != nil {
		t.Fatal(e)
	}
	if servingBound(root, 10, 10) == nil {
		t.Fatal("serving symlink accepted")
	}
	if e := os.Remove(filepath.Join(root, "link")); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(root, "protocol"), 0700); e != nil {
		t.Fatal(e)
	}
	socket, e := net.Listen("unix", filepath.Join(root, "protocol/control.sock"))
	if e != nil {
		t.Fatal(e)
	}
	defer socket.Close()
	if e := servingBound(root, 10, 10); e != nil {
		t.Fatal(e)
	}
	other, e := net.Listen("unix", filepath.Join(root, "foreign.sock"))
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if servingBound(root, 10, 10) == nil {
		t.Fatal("unconfigured socket accepted")
	}
}

func TestServingGuardCannotBeHiddenBySuccessfulStatus(t *testing.T) {
	root := t.TempDir()
	read, write, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer read.Close()
	defer write.Close()
	cmd := exec.Command("/bin/sh", "-c", `printf 'retained serving failure\n'; printf '0\n' > "$1"; read -r hold`, "fixture", filepath.Join(root, "command.status"))
	cmd.Stdin = read
	var log bytes.Buffer
	guard := errors.New("serving bound")
	e = supervise(cmd, &log, root, 2*time.Second, func() error { return guard })
	if !errors.Is(e, guard) || log.String() != "retained serving failure\n" {
		t.Fatalf("%q %v", log.String(), e)
	}
}
