// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// Source expectations precede the Clean-load body. Disposable target
// files and intercepted metadata/process leaves are not native qualification.
func TestStockCurrentStartupCommands(t *testing.T) {
	for _, slot := range []string{"a", "b"} {
		zone := "nomvium-rpz-" + slot + "."
		want := [][]string{{"local_zone", ".", "refuse"}, {"rpz_disable", "nomvium-rpz-a."}, {"rpz_disable", "nomvium-rpz-b."},
			{"auth_zone_reload", zone}, {"list_auth_zones"}, {"rpz_enable", zone}, {"flush_requestlist"}, {"flush_zone", "."}, {"local_zone_remove", "."}}
		commands := startupStockCommands(slot)
		if len(commands) != 9 {
			t.Fatal("not nine fixed startup commands")
		}
		for i, c := range commands {
			a, err := c.arguments(true)
			if err != nil || !reflect.DeepEqual(a, append([]string{"-c", filterControlConfig}, want[i]...)) {
				t.Fatal("startup vector/order", slot, i)
			}
		}
	}
	if startupStockCommands("") != nil || startupStockCommands("c") != nil {
		t.Fatal("unknown startup slot")
	}
}

func currentCompileFixture(t *testing.T, slot string, management bool, extra ...filtering.EnrolledSource) (*filterStore, string, string, filtering.Candidate) {
	t.Helper()
	s, _ := filterStoreWithRoles(t, management, extra...)
	s.policy.ResolverMode = filtering.StockResolverMode
	pb, _ := json.Marshal(s.policy)
	s.policyHash = publisherDigest(pb)
	s.state.Policy = s.policyHash
	s.state.Slot = slot
	s.state.MaxGeneration = 12
	s.state.AckGeneration = 7
	s.state.Sources[0].Names = 2
	s.state.Sources[0].Bytes = 24
	catalog := "NVFILTER2\nads.example.\t01\texcept\nother.example.\t00\tmanual\nx.home.arpa.\t01\tprotected\n"
	if len(extra) != 0 {
		if len(extra) != 1 || extra[0].Source.Format != "hosts" {
			t.Fatal("expected one extra hosts feed")
		}
		raw := []byte(":: ads.example\n")
		s.state.Sources[1] = filtering.Receipt{Source: extra[0].Source, Bytes: int64(len(raw)), SHA256: publisherDigest(raw), Names: 1}
		catalog = strings.Replace(catalog, "01\texcept", "03\texcept", 1)
	}
	manual := "ads.example.\texcept\nother.example.\tblock\n"
	s.state.Catalog = filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))}
	s.state.AckManual = publisherDigest([]byte(manual))
	p, err := s.policy.compilerPolicy()
	if err != nil {
		t.Fatal(err)
	}
	p.RPZSlot = slot
	c, err := filtering.CompileRetained(p, s.state.Sources, s.state.Catalog, strings.NewReader(catalog), strings.NewReader(manual), io.Discard, io.Discard, 7)
	if err != nil {
		t.Fatal(err)
	}
	s.state.RPZ = c.RPZ
	return s, catalog, manual, c
}
func TestStockCurrentRetainedCompile(t *testing.T) {
	for _, slot := range []string{"a", "b"} {
		s, cat, manual, want := currentCompileFixture(t, slot, false)
		c, err := compileCurrentFilter(s, strings.NewReader(cat), strings.NewReader(manual))
		if err != nil || c != want || c.Generation != 7 || c.Slot != slot {
			t.Fatal("ACK/slot replaced by maximum/parity", err)
		}
		for _, fault := range []string{"catalog", "manual", "rpz", "slot", "ack", "private", "provenance", "records"} {
			bad := *s
			state := *s.state
			bad.state = &state
			catalog, m := cat, manual
			switch fault {
			case "catalog":
				catalog += "extra.example.\t01\tfeed\n"
			case "manual":
				m = "ads.example.\tblock\n"
			case "rpz":
				state.RPZ.SHA256 = strings.Repeat("a", 64)
			case "slot":
				state.Slot = "c"
			case "ack":
				state.AckGeneration++
			case "private":
				m = "x.home.arpa.\tblock\n"
				state.AckManual = publisherDigest([]byte(m))
			case "provenance":
				catalog = "NVFILTER2\nads.example.\t02\tfeed\n"
				state.Catalog = filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))}
			case "records":
				catalog = "NVFILTER2\n"
				state.Catalog = filtering.Artifact{Bytes: int64(len(catalog)), SHA256: publisherDigest([]byte(catalog))}
			}
			if _, err := compileCurrentFilter(&bad, strings.NewReader(catalog), strings.NewReader(m)); err == nil {
				t.Fatal("mismatched retained material admitted", fault)
			}
		}
	}
}

type currentStoreFiles struct {
	*filterFilesFixture
	failClose  int
	closeCalls map[int]int
}

func (f *currentStoreFiles) close(fd int) error {
	f.closeCalls[fd]++
	if fd == f.failClose {
		return ErrUnavailable
	}
	return f.filterFilesFixture.close(fd)
}
func currentFilesFixture(t *testing.T, slot string, previous bool, extra ...filtering.EnrolledSource) (*filterStore, *currentStoreFiles, *filterCurrentCalls, map[string]string) {
	t.Helper()
	return currentFilesWithRoles(t, slot, previous, false, extra...)
}

func currentFilesWithRoles(t *testing.T, slot string, previous, management bool, extra ...filtering.EnrolledSource) (*filterStore, *currentStoreFiles, *filterCurrentCalls, map[string]string) {
	t.Helper()
	s, cat, manual, _ := currentCompileFixture(t, slot, management, extra...)
	disk := s.disk.files.(*filterFilesFixture)
	f := &currentStoreFiles{filterFilesFixture: disk, failClose: -1, closeCalls: make(map[int]int)}
	s.disk.files = f
	base := t.TempDir()
	paths := make(map[string]string)
	for i, path := range currentFilterPaths() {
		paths[path] = filepath.Join(base, []string{"db", "manual", "rpz", "config"}[i])
		if err := os.Mkdir(paths[path], 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := s.policy.compilerPolicy()
	p.RPZSlot = slot
	var rpz bytes.Buffer
	if _, err := filtering.CompileRetained(p, s.state.Sources, s.state.Catalog, strings.NewReader(cat), strings.NewReader(manual), io.Discard, &rpz, s.state.AckGeneration); err != nil {
		t.Fatal(err)
	}
	_, active, _ := filtering.StockSlot(slot)
	opposite, _ := filtering.OtherStockSlot(slot)
	_, inactive, _ := filtering.StockSlot(opposite)
	inputs := map[string]string{
		filepath.Join(paths[filterNames()[6]], "filter.catalog"): cat,
		filepath.Join(paths[filterNames()[2]], "filter.manual"):  manual,
		filepath.Join(paths["/var/unbound/nomvium"], active):     rpz.String(),
		filepath.Join(paths["/var/unbound/etc"], "unbound.conf"): filtering.StockResolverFragment,
	}
	s.policy.ResolverConfig = publisherDigest([]byte(filtering.StockResolverFragment))
	if previous {
		p.RPZSlot = opposite
		var prior bytes.Buffer
		c, err := filtering.CompileRetained(p, s.state.Sources, s.state.Catalog, strings.NewReader(cat), strings.NewReader(manual), io.Discard, &prior, 6)
		if err != nil {
			t.Fatal(err)
		}
		s.state.Previous = &filterPrevious{Slot: opposite, Generation: 6, Catalog: s.state.Catalog, RPZ: c.RPZ, Manual: s.state.AckManual}
		inputs[filepath.Join(paths[filterNames()[6]], "filter.catalog.previous")] = cat
		inputs[filepath.Join(paths[filterNames()[2]], "filter.manual.previous")] = manual
		inputs[filepath.Join(paths["/var/unbound/nomvium"], inactive)] = prior.String()
	}
	for name, data := range inputs {
		mode := os.FileMode(0o600)
		if strings.HasSuffix(name, ".rpz") || strings.HasSuffix(name, ".conf") {
			mode = 0o644
		}
		if err := os.WriteFile(name, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(name, mode); err != nil {
			t.Fatal(err)
		}
	}
	project := func(info os.FileInfo) (verifierFacts, error) {
		v, err := filterFileFacts(info)
		v.uid, v.gid = 0, 0
		if info.IsDir() {
			v.links = 2
		}
		return v, err
	}
	calls := &filterCurrentCalls{filterResolverCalls: filterResolverCalls{
		openRoot: func(path string) (*os.Root, error) {
			if paths[path] == "" {
				t.Fatal("nonfixed root", path)
			}
			return os.OpenRoot(paths[path])
		}, facts: project,
	}, lstat: func(path string) (os.FileInfo, error) {
		if paths[path] == "" {
			t.Fatal("nonfixed named root", path)
		}
		return os.Lstat(paths[path])
	}}
	info, err := os.Stat(paths[filterNames()[6]])
	if err != nil {
		t.Fatal(err)
	}
	v, err := project(info)
	if err != nil {
		t.Fatal(err)
	}
	disk.nodes[filterNames()[6]].facts = v
	s.disk.facts[6] = v
	info, err = os.Stat(paths[filterNames()[2]])
	if err != nil {
		t.Fatal(err)
	}
	v, err = project(info)
	if err != nil {
		t.Fatal(err)
	}
	disk.nodes[filterNames()[2]].facts = v
	pb, _ := json.Marshal(s.policy)
	s.policyHash = publisherDigest(pb)
	s.state.Policy = s.policyHash
	sb, _ := json.Marshal(s.state)
	eb, _ := json.Marshal(filterEnrollment{Version: 1, Policy: s.policyHash, Incarnation: s.policy.Incarnation, Profile: s.policy.Profile})
	for name, data := range map[string][]byte{filterNames()[3]: pb, filterNames()[8]: sb, filterNames()[9]: eb} {
		disk.nodes[name].data = bytes.Clone(data)
		disk.nodes[name].facts.size = int64(len(data))
	}
	for i, name := range filterNames() {
		s.disk.facts[i] = disk.nodes[name].facts
	}
	s.disk.staged = bytes.Clone(sb)
	s.enrollmentHash = publisherDigest(eb)
	return s, f, calls, paths
}

// Harness-only disposal of known inert target descriptors after assertions.
// Never retry an attempted product close or issue resource/owner proof from it.
func disposeCurrentFixture(f *filterCurrent) {
	if f == nil {
		return
	}
	for i := range f.files {
		h := &f.files[i]
		if h.file != nil && !h.attempted {
			_ = h.file.Close()
			h.attempted = true
		}
	}
	for i, r := range f.dirs {
		if r != nil && !f.dirClosed[i] {
			_ = r.Close()
			f.dirClosed[i] = true
		}
	}
}

func TestStockCurrentActualFilesAndDrift(t *testing.T) {
	for _, fault := range []string{"none", "catalog", "manual", "active", "previous-catalog", "previous-manual", "previous-rpz", "missing-catalog", "missing-manual", "missing-active", "missing-previous-catalog", "missing-previous", "missing-previous-rpz", "unexpected-previous-catalog", "unexpected-previous-manual", "unexpected-previous", "next", "config", "state", "policy", "enrollment", "drift", "reader-close"} {
		t.Run(fault, func(t *testing.T) {
			prior := !strings.HasPrefix(fault, "unexpected-")
			s, files, calls, paths := currentFilesFixture(t, "b", prior)
			_, active, _ := filtering.StockSlot("b")
			_, inactive, _ := filtering.StockSlot("a")
			changed := ""
			switch fault {
			case "catalog":
				changed = filepath.Join(paths[filterNames()[6]], "filter.catalog")
			case "manual":
				changed = filepath.Join(paths[filterNames()[2]], "filter.manual")
			case "active":
				changed = filepath.Join(paths["/var/unbound/nomvium"], active)
			case "previous-catalog":
				changed = filepath.Join(paths[filterNames()[6]], "filter.catalog.previous")
			case "previous-manual":
				changed = filepath.Join(paths[filterNames()[2]], "filter.manual.previous")
			case "previous-rpz":
				changed = filepath.Join(paths["/var/unbound/nomvium"], inactive)
			case "missing-catalog":
				if err := os.Remove(filepath.Join(paths[filterNames()[6]], "filter.catalog")); err != nil {
					t.Fatal(err)
				}
			case "missing-manual":
				if err := os.Remove(filepath.Join(paths[filterNames()[2]], "filter.manual")); err != nil {
					t.Fatal(err)
				}
			case "missing-active":
				if err := os.Remove(filepath.Join(paths["/var/unbound/nomvium"], active)); err != nil {
					t.Fatal(err)
				}
			case "missing-previous-catalog":
				if err := os.Remove(filepath.Join(paths[filterNames()[6]], "filter.catalog.previous")); err != nil {
					t.Fatal(err)
				}
			case "missing-previous":
				if err := os.Remove(filepath.Join(paths[filterNames()[2]], "filter.manual.previous")); err != nil {
					t.Fatal(err)
				}
			case "missing-previous-rpz":
				if err := os.Remove(filepath.Join(paths["/var/unbound/nomvium"], inactive)); err != nil {
					t.Fatal(err)
				}
			case "unexpected-previous-catalog":
				changed = filepath.Join(paths[filterNames()[6]], "filter.catalog.previous")
			case "unexpected-previous-manual":
				changed = filepath.Join(paths[filterNames()[2]], "filter.manual.previous")
			case "unexpected-previous":
				changed = filepath.Join(paths["/var/unbound/nomvium"], inactive)
			case "next":
				changed = filepath.Join(paths[filterNames()[6]], "filter.catalog.next")
			case "config":
				changed = filepath.Join(paths["/var/unbound/etc"], "unbound.conf")
			case "state", "policy", "enrollment":
				i := 8
				if fault == "policy" {
					i = 3
				}
				if fault == "enrollment" {
					i = 9
				}
				files.nodes[filterNames()[i]].data[0] = ' '
			}
			if changed != "" {
				if err := os.WriteFile(changed, []byte("changed\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			current := &filterCurrent{root: s, calls: calls}
			t.Cleanup(func() { disposeCurrentFixture(current) })
			err := current.open()
			if err == nil {
				err = current.verify()
			}
			if fault == "none" || fault == "drift" || fault == "reader-close" {
				if err != nil {
					t.Fatal("current inputs refused", err)
				}
				if current.candidate.Generation != 7 || current.candidate.Slot != "b" || current.candidate.Records != 1 {
					t.Fatal("computed current identity")
				}
				if fault == "drift" {
					if err := os.WriteFile(filepath.Join(paths["/var/unbound/nomvium"], active), []byte("changed\n"), 0o644); err != nil {
						t.Fatal(err)
					}
					if current.guard() == nil {
						t.Fatal("named/held drift accepted")
					}
				} else if fault == "reader-close" {
					if current.files[0].file.Close() != nil {
						t.Fatal("fixture close")
					}
					if current.close() == nil || !s.disk.uncertain || !files.lockHeld {
						t.Fatal("unknown reader close released custody")
					}
					if current.close() == nil {
						t.Fatal("reader close replay")
					}
				} else if current.close() != nil {
					t.Fatal("known input closure")
				}
			} else if err == nil {
				t.Fatal("input mismatch/absence admitted", fault)
			}
			if len(files.trace) != 0 || !files.lockHeld {
				t.Fatal("file verification wrote state or released writer")
			}
		})
	}
}

type currentStockQualification struct{ envelope filterResourceEnvelope }

func (*currentStockQualification) admission(*filterStore, *publisherInstallation) error { return nil }
func (q *currentStockQualification) resourceEnvelope() (filterResourceEnvelope, error) {
	return q.envelope, nil
}
func (*currentStockQualification) executableDigest(string) (string, error) {
	return publisherDigest([]byte("inert resolver fixture")), nil
}
func (*currentStockQualification) stockProfile(s *filterStore) error {
	if !currentFilterPhase(s) {
		return ErrNativeQualification
	}
	return nil
}

func TestStockCurrentOwnedLoadAndFailures(t *testing.T) {
	for _, slot := range []string{"a", "b"} {
		for fail := -1; fail < 14; fail++ {
			t.Run(slot+"-"+strconv.Itoa(fail), func(t *testing.T) {
				s, files, currentCalls, _ := currentFilesFixture(t, slot, fail%2 == 0)
				durable := bytes.Clone(s.disk.staged)
				before, _ := json.Marshal(s.state)
				starts, stops, releases := 0, 0, 0
				var retained *resolverOwner
				calls := &resolverOwnerCalls{current: currentCalls}
				calls.control = &filterControlCalls{publisherOSCalls: publisherOSCalls{
					openNull: func() (*os.File, error) { return os.OpenFile(os.DevNull, os.O_RDWR, 0) },
					start: func(path string, argv []string, attr *os.ProcAttr) (*os.Process, error) {
						i := starts
						starts++
						if path != publisherEntryPath || len(argv) < 3 || argv[1] != "filter-control" || len(attr.Files) != 3 {
							t.Fatal("nonfixed helper")
						}
						c := startupStockCommands(slot)[i]
						want, _ := c.arguments(true)
						if !reflect.DeepEqual(argv[2:], want) {
							t.Fatal("changed nine-helper ordering")
						}
						reply := "ok\n"
						if i == 4 {
							reply = "nomvium-rpz-a.\tno serial\nnomvium-rpz-b.\tno serial\n"
							reply = strings.Replace(reply, "nomvium-rpz-"+slot+".\tno serial", "nomvium-rpz-"+slot+".\tserial 7", 1)
						}
						if i == 7 {
							reply = "ok removed 0 rrsets, 0 messages and 0 key entries\n"
						}
						if fail == i {
							if i == 4 {
								reply = strings.Replace(reply, "serial 7", "serial 12", 1)
							} else {
								reply = "bad\n"
							}
						}
						if _, err := attr.Files[1].Write([]byte(reply)); err != nil {
							t.Fatal(err)
						}
						if fail == 11 && i == 8 {
							files.failClose = s.disk.held[8]
						}
						if fail == 12 && i == 8 {
							if retained == nil || retained.active.control.current.files[0].file.Close() != nil {
								t.Fatal("fixture reader close")
							}
						}
						if fail == 13 {
							return &os.Process{Pid: 100 + i}, ErrUnavailable
						}
						return &os.Process{Pid: 100 + i}, nil
					},
					wait4: func(pid int, out *syscall.WaitStatus, _ int, _ *syscall.Rusage) (int, error) {
						if fail == 9 {
							return -1, syscall.EINTR
						}
						*out = 0
						return pid, nil
					},
					kill: func(*os.Process) error { stops++; return nil },
					release: func(*os.Process) error {
						releases++
						if fail == 10 {
							return ErrUnavailable
						}
						return nil
					},
				}}
				o, install, _ := resolverFixture(t, calls)
				retained = o
				t.Cleanup(func() {
					if o.active.control != nil {
						disposeCurrentFixture(o.active.control.current)
					}
				})
				// Only fixture metadata/images are added; no native issuer is minted.
				v := install.names[resolverDaemonPath]
				install.names[filterControlPath] = v
				life := o.active
				life.started, life.launchAttempted, life.setupKnown, life.nullCloseAttempted = true, true, true, true
				life.borrowed = s
				life.original.process = &os.Process{Pid: 43}
				life.original.startPID = 43
				life.original.wait4 = func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error) { return 0, nil }
				q := &currentStockQualification{envelope: o.resources.envelope}
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				until, _ := ctx.Deadline()
				err := o.firstLoad(ctx, s, q, until, 99)
				cancel()
				if (err == nil) != (fail == -1) || life.loaded != (fail == -1) {
					t.Fatal("unknown current load acknowledged", slot, fail, err)
				}
				if fail >= 0 && fail < 9 && starts != fail+1 {
					t.Fatal("continued after failed command", fail, starts)
				}
				if fail == 9 || fail == 10 || fail == 13 {
					if starts != 1 {
						t.Fatal("start/wait/Release error continued")
					}
				}
				if fail == -1 || fail == 11 || fail == 12 {
					if starts != 9 {
						t.Fatal("did not reach exactly nine commands")
					}
				}
				if fail >= 0 && (!o.uncertain || life.borrowed != s || !files.lockHeld) {
					t.Fatal("unknown load refunded custody")
				}
				if fail == -1 && (life.borrowed != nil || files.lockHeld || releases != 9 || stops != 0) {
					t.Fatal("known writer/helper closure missing")
				}
				after, _ := json.Marshal(s.state)
				if !bytes.Equal(before, after) || !bytes.Equal(durable, files.nodes[filterNames()[8]].data) || len(files.trace) != 0 {
					t.Fatal("Clean load advanced durable state/freshness")
				}
				for _, count := range files.closeCalls {
					if count > 1 {
						t.Fatal("ledger descriptor close retried")
					}
				}
				priorStarts := starts
				if o.firstLoad(context.Background(), s, q, time.Now().Add(time.Minute), 100) == nil || starts != priorStarts {
					t.Fatal("current load replayed")
				}
			})
		}
	}
}

type currentOldCustodyUnknown struct{ resolverOwnerQualification }

func (*currentOldCustodyUnknown) current(*resolverOwner) error { return ErrNativeQualification }

func TestStockCurrentBadPhasesAndOldCustody(t *testing.T) {
	for _, phase := range []string{"Loading", "Updating", "Pending", "unknown"} {
		s, _, _, _ := currentFilesFixture(t, "a", false)
		s.state.Phase = phase
		if currentFilterPhase(s) || (&filterCurrent{root: s}).open() == nil {
			t.Fatal("uncertain phase admitted", phase)
		}
	}
	o, _, q := resolverFixture(t, nil)
	o.qualified = &currentOldCustodyUnknown{q}
	if o.start() == nil || !o.uncertain || o.active.original.process != nil {
		t.Fatal("missing genuine previous-owner/current binding launched")
	}
}
