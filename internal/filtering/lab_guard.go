// SPDX-License-Identifier: BSD-3-Clause
package filtering

import "strings"

// LabGuardConfig is restricted to the fixed loopback fixture.
func LabGuardConfig() string {
	head, zones, _ := strings.Cut(StockResolverFragment, "rpz:\n")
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
` + zones + StockControlFragment + `stub-zone:
    name: "lab.example."
    stub-addr: 127.0.0.1@15455
    stub-first: no
    stub-prime: no
`
	return config
}
