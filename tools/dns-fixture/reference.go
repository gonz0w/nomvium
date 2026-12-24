// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const referenceTTL uint32 = 3600
const privateApex = "home.arpa."
const reverseApex = "100.51.198.in-addr.arpa."

// Each reference RRset has exactly one record, as required by signRecord.
func referenceZones(public ed25519.PublicKey, private ed25519.PrivateKey, start, end time.Time, protection bool) map[string]string {
	key := record{apex, 48, keyData(public), "257 3 15 " + base64.StdEncoding.EncodeToString(public)}
	tag := keyTag(key.data)
	secure := []record{soa(apex, referenceTTL), key, {apex, 2, mustName("ns." + apex), "ns." + apex}, a("ns."+apex, 53)}
	var forward, reverse strings.Builder
	forward.WriteString(render(soa(privateApex, 0), 0))
	fmt.Fprintf(&forward, "%s 0 IN NS ns.home.arpa.\nns.home.arpa. 0 IN A 198.51.100.53\n", privateApex)
	// Use an in-zone name for the reverse SOA MNAME and its NS.
	reverse.WriteString(render(soa(reverseApex, 0), 0))
	fmt.Fprintf(&reverse, "%s 0 IN NS ns.%s\nns.%s 0 IN A 198.51.100.53\n", reverseApex, reverseApex, reverseApex)
	for i := 1; i <= 16; i++ {
		label := fmt.Sprintf("load%02d.", i)
		name := label + apex
		ip6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:1::%x", i))
		secure = append(secure, a(name, byte(i)), record{name, 28, ip6.AsSlice(), ip6.String()},
			record{"alias" + name, 5, mustName(name), name})
		fmt.Fprintf(&forward, "%s 0 IN A 198.51.100.%d\n%s 0 IN AAAA 2001:db8:2::%x\n", label+privateApex, i, label+privateApex, i)
		fmt.Fprintf(&reverse, "%d.%s 0 IN PTR %s\n", i, reverseApex, label+privateApex)
	}
	if protection {
		for _, name := range []string{"local.secure.test.", "office.secure.test."} {
			secure = append(secure, record{name, 1, []byte{10, 58, 4, 9}, "10.58.4.9"})
		}
		forward.WriteString("lease.home.arpa. 0 IN A 10.58.4.9\nlease.home.arpa. 0 IN AAAA fd58:4::9\n")
	}
	secure = append(secure, nsecRecords(secure)...)
	var signed strings.Builder
	for _, rr := range secure {
		signed.WriteString(render(rr, referenceTTL))
		signed.WriteString(signRecord(rr, referenceTTL, private, tag, start, end))
	}
	files := map[string]string{"secure.zone": signed.String(), "anchor": render(key, referenceTTL),
		"private.zone": forward.String(), "reverse.zone": reverse.String()}
	if protection {
		files["public.zone"] = render(soa("public.test.", 0), 0) + `public.test. 0 IN NS ns.public.test.
ns.public.test. 0 IN A 192.0.2.53
web.public.test. 0 IN A 192.0.2.40
v4.public.test. 0 IN A 10.58.4.9
v6.public.test. 0 IN AAAA fd58:4::9
alias.public.test. 0 IN CNAME target.public.test.
target.public.test. 0 IN A 10.58.4.9
host.office.public.test. 0 IN A 10.58.4.9
host.office.public.test. 0 IN AAAA fd58:4::9
host.otheroffice.public.test. 0 IN A 10.58.4.9
`
	}
	return files
}

// The manifest is written last. Retain incomplete directories on failure.
func generateReference(output string, now time.Time) error {
	return generateScopeZones(output, now, false)
}

func generateScopeZones(output string, now time.Time, protection bool) error {
	if err := os.Mkdir(output, 0700); err != nil {
		return err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	start, end := now.UTC().Add(-time.Hour), now.UTC().Add(72*time.Hour)
	hashes := map[string]string{}
	for name, data := range referenceZones(public, private, start, end, protection) {
		if err := os.WriteFile(filepath.Join(output, name), []byte(data), 0600); err != nil {
			return err
		}
		hashes[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
	}
	profile := "m1-reference"
	if protection {
		profile = "scope-private"
	}
	receipt, err := json.MarshalIndent(map[string]any{
		"profile": profile, "generated": now.UTC(), "signature_inception": start,
		"signature_expiration": end, "files_sha256": hashes,
	}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(output, "fixture.json"), append(receipt, '\n'), 0600)
}
