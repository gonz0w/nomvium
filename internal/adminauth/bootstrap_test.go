// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

type bootstrapFixture struct {
	Configurations map[string]struct {
		Bytes []int          `json:"bytes"`
		Want  map[string]any `json:"want"`
	} `json:"configurations"`
	LoaderCases map[string]struct {
		Input map[string]any `json:"input"`
		Want  map[string]any `json:"want"`
	} `json:"loader_cases"`
	BootstrapCases []struct {
		ID    string           `json:"id"`
		Steps []map[string]any `json:"steps"`
	} `json:"bootstrap_cases"`
	Facts        []map[string]any  `json:"base_valid_facts"`
	Names        []string          `json:"fixed_names_for_synthetic_trace_only"`
	UID          int64             `json:"synthetic_effective_uid"`
	ErrorClasses map[string]string `json:"error_classes"`
}

func bootstrapLiterals(t testing.TB) *bootstrapFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/bootstrap-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture bootstrapFixture
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Configurations) != 51 || len(fixture.LoaderCases) != 205 || len(fixture.BootstrapCases) != 9 {
		t.Fatal("unexpected independently frozen bootstrap counts")
	}
	return &fixture
}

func normalizedBootstrap(value any) any {
	data, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	var result any
	if err := json.Unmarshal(data, &result); err != nil {
		panic(err)
	}
	return result
}

func compareBootstrap(t testing.TB, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(normalizedBootstrap(got), normalizedBootstrap(want)) {
		data, _ := json.Marshal(got)
		expected, _ := json.Marshal(want)
		t.Fatalf("bootstrap literal mismatch\ngot %s\nwant %s", data, expected)
	}
}

func bootstrapError(err error) string {
	switch err {
	case nil:
		return ""
	case ErrConfiguration:
		return "ErrConfiguration"
	case ErrInitialized:
		return "ErrInitialized"
	case ErrUnavailable:
		return "ErrUnavailable"
	case ErrBusy:
		return "ErrBusy"
	default:
		return "unexpected error"
	}
}

func byteList(data []byte) []int {
	out := make([]int, len(data))
	for i, b := range data {
		out[i] = int(b)
	}
	return out
}

func literalBytes(values []int) []byte {
	out := make([]byte, len(values))
	for i, v := range values {
		if v < 0 || v > 255 {
			panic("invalid public byte literal")
		}
		out[i] = byte(v)
	}
	return out
}

func parsedBootstrap(c bootstrapConfig) map[string]any {
	return map[string]any{"principal": c.principal, "verifier_bytes": byteList(c.verifier[:]), "policy_reference": c.policy}
}

type bootstrapFilesFake struct {
	fixture                *bootstrapFixture
	spec                   map[string]any
	mu                     sync.Mutex
	trace                  []map[string]any
	uncertain              []int
	fstatCalls, lstatCalls [5]int
	readCalls              int
	clockFailure           atomic.Bool
}

func newBootstrapFiles(f *bootstrapFixture, spec map[string]any) *bootstrapFilesFake {
	return &bootstrapFilesFake{fixture: f, spec: spec, trace: make([]map[string]any, 0), uncertain: make([]int, 0)}
}

var bootstrapFixtureError = errors.New("synthetic private provider detail must not escape")

func (f *bootstrapFilesFake) record(call map[string]any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, call)
	failure, ok := f.spec["fail"].(map[string]any)
	if !ok {
		return nil
	}
	for key, value := range failure {
		if !reflect.DeepEqual(normalizedBootstrap(call[key]), normalizedBootstrap(value)) {
			return nil
		}
	}
	return bootstrapFixtureError
}

func (f *bootstrapFilesFake) effectiveUID() int64 {
	_ = f.record(map[string]any{"op": "geteuid"})
	if value, ok := f.spec["uid"]; ok {
		return number(value)
	}
	return f.fixture.UID
}

func (f *bootstrapFilesFake) node(name string) int {
	for i, fixed := range f.fixture.Names {
		if fixed == name {
			return i
		}
	}
	return -1
}

func (f *bootstrapFilesFake) facts(node int, phase string) verifierFacts {
	values := make(map[string]any)
	for key, value := range f.fixture.Facts[node] {
		values[key] = value
	}
	uid := f.fixture.UID
	if value, ok := f.spec["uid"]; ok {
		uid = number(value)
	}
	if node >= 3 {
		values["uid"], values["gid"] = uid, uid
	}
	if node == 4 {
		values["size"] = len(f.fixture.Configurations[field(f.spec, "config", "valid")].Bytes)
	}
	for _, key := range []string{"facts", "observations"} {
		changes, _ := f.spec[key].([]any)
		for _, item := range changes {
			change := item.(map[string]any)
			if int(number(change["node"])) == node && (key == "facts" || change["phase"] == phase) {
				values[change["field"].(string)] = change["value"]
			}
		}
	}
	n := func(key string) int64 { return number(values[key]) }
	return verifierFacts{device: n("device"), inode: uint64(n("inode")), uid: uint32(n("uid")), gid: uint32(n("gid")), mode: uint32(n("mode")), links: uint64(n("links")), size: n("size"), mtimeS: n("mtime_s"), mtimeNS: n("mtime_ns"), ctimeS: n("ctime_s"), ctimeNS: n("ctime_ns"), flags: uint32(n("flags")), generation: uint32(n("generation"))}
}

func (f *bootstrapFilesFake) lstat(name string) (verifierFacts, error) {
	node := f.node(name)
	if node < 0 {
		return verifierFacts{}, bootstrapFixtureError
	}
	f.mu.Lock()
	phase := "before"
	if f.lstatCalls[node] > 0 {
		phase = "final"
	}
	f.lstatCalls[node]++
	f.mu.Unlock()
	if err := f.record(map[string]any{"op": "lstat", "node": node, "phase": phase}); err != nil {
		return verifierFacts{}, err
	}
	observation := phase
	if phase == "final" {
		observation = "final-lstat"
	}
	return f.facts(node, observation), nil
}

func (f *bootstrapFilesFake) open(name string, directory bool) (int, error) {
	node := f.node(name)
	if node < 0 {
		return -1, bootstrapFixtureError
	}
	flags := []string{"RDONLY", "CLOEXEC", "NOFOLLOW", "NONBLOCK"}
	if directory {
		flags = append(flags, "DIRECTORY")
	}
	if err := f.record(map[string]any{"op": "open", "node": node, "flags": flags}); err != nil {
		return -1, err
	}
	return node, nil // Synthetic descriptor zero is valid and must be closed.
}

func (f *bootstrapFilesFake) fstat(node int) (verifierFacts, error) {
	if node < 0 || node >= 5 {
		return verifierFacts{}, bootstrapFixtureError
	}
	f.mu.Lock()
	phase := "after-open"
	if f.fstatCalls[node] > 0 {
		phase = "final"
	}
	f.fstatCalls[node]++
	f.mu.Unlock()
	if err := f.record(map[string]any{"op": "fstat", "node": node, "phase": phase}); err != nil {
		return verifierFacts{}, err
	}
	observation := phase
	if phase == "final" {
		observation = "final-fstat"
	}
	return f.facts(node, observation), nil
}

func (f *bootstrapFilesFake) pread(node int, data []byte, offset int64) (int, error) {
	f.mu.Lock()
	pass := f.readCalls
	f.readCalls++
	f.mu.Unlock()
	if err := f.record(map[string]any{"op": "pread", "node": node, "pass_index": pass, "offset": offset, "buffer_bytes": len(data)}); err != nil {
		return 0, err
	}
	settings := map[string]any{}
	if reads, ok := f.spec["reads"].(map[string]any); ok {
		if value, ok := reads[strconv.Itoa(pass)].(map[string]any); ok {
			settings = value
		}
	}
	name := field(settings, "config", field(f.spec, "config", "valid"))
	material := literalBytes(f.fixture.Configurations[name].Bytes)
	copy(data, material)
	count := len(material)
	if value, ok := settings["count"]; ok {
		count = int(number(value))
	}
	if settings["error"] != nil {
		return count, bootstrapFixtureError
	}
	return count, nil
}

func (f *bootstrapFilesFake) close(node int) error {
	err := f.record(map[string]any{"op": "close", "node": node})
	for _, value := range f.specList("close_errors") {
		if int(number(value)) == node {
			err = bootstrapFixtureError
		}
	}
	if err != nil {
		f.mu.Lock()
		f.uncertain = append(f.uncertain, node)
		f.mu.Unlock()
	}
	return err
}

func (f *bootstrapFilesFake) specList(key string) []any {
	values, _ := f.spec[key].([]any)
	return values
}

func (f *bootstrapFilesFake) factory(principal string, verifier [32]byte) (*Manager, error) {
	_ = f.record(map[string]any{"op": "factory", "principal": principal, "verifier_bytes": byteList(verifier[:])})
	switch field(f.spec, "factory", "valid") {
	case "error":
		return nil, bootstrapFixtureError
	case "nil-manager":
		return nil, nil
	case "nil-state":
		return &Manager{}, nil
	case "mismatch-principal":
		principal = "other"
	case "mismatch-verifier":
		verifier[0] ^= 1
	}
	return newManager(principal, verifier, func() (int64, error) {
		if f.clockFailure.Load() {
			return 0, bootstrapFixtureError
		}
		return 0, nil
	}, func(dst []byte) error {
		for i := range dst {
			dst[i] = byte(i)
		} // Public ascending bytes only.
		return nil
	})
}

func (f *bootstrapFilesFake) snapshot() ([]map[string]any, map[string]int, []int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	trace := append(make([]map[string]any, 0, len(f.trace)), f.trace...)
	counts := make(map[string]int)
	for _, call := range trace {
		counts[call["op"].(string)]++
	}
	return trace, counts, append(make([]int, 0, len(f.uncertain)), f.uncertain...)
}

func (f *bootstrapFilesFake) start(s *bootstrapState) (*Bootstrap, error) {
	return s.start(func() (bootstrapConfig, error) { return loadVerifier(f, field(f.spec, "target", "openbsd")) }, f.factory)
}

func TestIndependentBootstrapConfigurations(t *testing.T) {
	fixture := bootstrapLiterals(t)
	for id, item := range fixture.Configurations {
		t.Run(id, func(t *testing.T) {
			data := literalBytes(item.Bytes)
			config, err := parseVerifier(data)
			result := map[string]any{"error": bootstrapError(err)}
			if err == nil {
				for i := range data {
					data[i] ^= 255
				}
				result["parsed"] = parsedBootstrap(config)
			} else if config != (bootstrapConfig{}) {
				t.Fatal("partial refused configuration")
			}
			compareBootstrap(t, result, item.Want)
		})
	}
}

func TestIndependentBootstrapLoaderCases(t *testing.T) {
	fixture := bootstrapLiterals(t)
	for id, item := range fixture.LoaderCases {
		t.Run(id, func(t *testing.T) {
			files := newBootstrapFiles(fixture, item.Input)
			var owner bootstrapState
			b, err := files.start(&owner)
			trace, counts, uncertain := files.snapshot()
			result := map[string]any{"error": bootstrapError(err), "bootstrap_is_nil": b == nil, "factory_calls": counts["factory"], "trace": trace, "call_counts": counts, "close_unproven_nodes": uncertain}
			if b != nil {
				m := b.Authentication()
				if m == nil || m.state == nil {
					t.Fatal("bootstrap lacks usable manager")
				}
				result["parsed"] = parsedBootstrap(bootstrapConfig{principal: m.state.principal, verifier: m.state.verifier, policy: b.PolicyReference()})
				result["manager_identity"] = "manager-1"
			}
			if err != nil && err.Error() != fixture.ErrorClasses[bootstrapError(err)] {
				t.Fatal("nonfixed error text")
			}
			compareBootstrap(t, result, item.Want)
		})
	}
}
