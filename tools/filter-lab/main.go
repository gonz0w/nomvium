// SPDX-License-Identifier: BSD-3-Clause
// Command filter-lab emits only fixed synthetic inputs for the NIC-free lab.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"

	"github.com/gonz0w/nomvium/internal/filtering"
)

func fixture() (map[string]string, error) {
	source := filtering.Source{ID: "local", Format: "domains"}
	var run, zone, catalog bytes.Buffer
	inputs := []filtering.Input{{Source: source, Reader: strings.NewReader("ads.lab.example.\nexcept.lab.example.\nprivate.lab.example.\n")}}
	m, err := filtering.Prepare(inputs, [filtering.MaxSources]io.Writer{&run})
	if err != nil {
		return nil, err
	}
	p := filtering.Policy{Sources: []filtering.Source{source}, ProtectedSuffixes: []string{"private.lab.example."}, RPZSlot: "a"}
	_, err = filtering.Compile(p, m, []io.Reader{&run}, strings.NewReader("except.lab.example.\texcept\n"), &catalog, &zone, 1)
	if err != nil {
		return nil, err
	}
	head, zones, _ := strings.Cut(filtering.StockResolverFragment, "rpz:\n")
	config := head + `    interface: 127.0.0.1
    port: 15353
    username: "_unbound"
    chroot: "/var/unbound"
    directory: "/var/unbound"
    pidfile: ""
    use-syslog: no
    do-not-query-localhost: no
    domain-insecure: "lab.example."
    outgoing-range: 64
    num-queries-per-thread: 32
rpz:
` + zones + filtering.StockControlFragment + `stub-zone:
    name: "lab.example."
    stub-addr: 127.0.0.1@15455
    stub-first: no
    stub-prime: no
`
	return map[string]string{"filter-a.rpz": zone.String(), "filter.catalog": catalog.String(), "guard.conf": config}, nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "issue-stock" {
		if !issueProfile(os.Stdin, os.Stdout, true) {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "issue" {
		if !issue(os.Stdin, os.Stdout) {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 {
		os.Exit(64)
	}
	data, err := fixture()
	if err != nil || json.NewEncoder(os.Stdout).Encode(data) != nil {
		os.Exit(1)
	}
}
