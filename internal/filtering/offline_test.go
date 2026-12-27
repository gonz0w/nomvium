// SPDX-License-Identifier: BSD-3-Clause
package filtering

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

const offlinePlanLiteral = `{"v":1,"policy":"1111111111111111111111111111111111111111111111111111111111111111","compiler":{"Sources":[{"ID":"local","Format":"domains"}],"ProtectedSuffixes":["home.arpa."],"ProtectedNames":[],"RPZSlot":"a"}}`

func TestOfflineSeedCanonicalPlan(t *testing.T) {
	p, err := parseOfflineSeedPlan([]byte(offlinePlanLiteral))
	if err != nil || p.Compiler.RPZSlot != "a" || p.Compiler.Sources[0] != (Source{"local", "domains"}) {
		t.Fatal("fixed data plan rejected")
	}
	for _, raw := range []string{
		offlinePlanLiteral + "\n",
		strings.Replace(offlinePlanLiteral, `"v":1`, `"v":1,"v":1`, 1),
		strings.Replace(offlinePlanLiteral, `"v":1`, `"v":1,"generation":1`, 1),
		strings.Replace(offlinePlanLiteral, `"v":1`, `"v":2`, 1),
		strings.Replace(offlinePlanLiteral, `"RPZSlot":"a"`, `"RPZSlot":"b"`, 1),
		strings.Replace(offlinePlanLiteral, `"RPZSlot":"a"`, `"RPZSlot":""`, 1),
		strings.Replace(offlinePlanLiteral, strings.Repeat("1", 64), strings.Repeat("0", 64), 1),
		strings.Replace(offlinePlanLiteral, `"Format":"domains"`, `"Format":"adblock"`, 1),
		strings.Replace(offlinePlanLiteral, `"ProtectedNames":[]`, `"ProtectedNames":[],"url":"https://invalid.example"`, 1),
		strings.Repeat(" ", workerFrameLimit+1), "",
	} {
		if _, err = parseOfflineSeedPlan([]byte(raw)); err == nil {
			t.Fatal("noncanonical/unsupported plan accepted")
		}
	}
}

func TestOfflineSeedLocalDataMatchesRootDeclaration(t *testing.T) {
	p, err := parseOfflineSeedPlan([]byte(offlinePlanLiteral))
	if err != nil {
		t.Fatal(err)
	}
	feed := "ADS.EXAMPLE\nprivate.home.arpa\n"
	manual := "ads.example.\texcept\n"
	m, runs := prepareTest(t, []Input{{p.Compiler.Sources[0], strings.NewReader(feed)}})
	var catalog, rpz bytes.Buffer
	c, err := compileSeed(p, m, runs, strings.NewReader(manual), &catalog, &rpz)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.String() != "NVFILTER2\nads.example.\t01\texcept\nprivate.home.arpa.\t01\tprotected\n" || c.Generation != 1 || c.Records != 0 || !strings.HasPrefix(rpz.String(), "$ORIGIN nomvium-rpz-a.\n") {
		t.Fatal("wrong initial canonical data")
	}
	manualArtifact, err := offlineDigest(strings.NewReader(manual))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := offlineDeclaration(p, m, c, manualArtifact)
	if err != nil {
		t.Fatal(err)
	}
	// Independent root-consumer shape, rather than decoding the producer's type.
	var root struct {
		Version uint8     `json:"v"`
		Policy  string    `json:"policy"`
		Catalog Artifact  `json:"catalog"`
		Manual  string    `json:"manual_sha256"`
		Sources []Receipt `json:"sources"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&root) != nil || root.Version != 1 || root.Policy != p.Policy || root.Catalog != c.Catalog || root.Manual != manualArtifact.SHA256 || len(root.Sources) != 1 {
		t.Fatal("incompatible root seed declaration")
	}
	sum := sha256.Sum256([]byte(feed))
	if root.Sources[0].SHA256 != hex.EncodeToString(sum[:]) || root.Sources[0].Bytes != int64(len(feed)) || root.Sources[0].Source.ID != "local" || root.Sources[0].Names != 2 {
		t.Fatal("local bytes/ID provenance lost")
	}
	for _, forbidden := range []string{"https", "fetch", "fresh", "ack", "generation", "incarnation", "native"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatal("seed declaration manufactures authority/provenance")
		}
	}
	c.Generation = 2
	if _, err := offlineDeclaration(p, m, c, manualArtifact); err == nil {
		t.Fatal("noninitial generation accepted")
	}
	c.Generation, p.Compiler.RPZSlot = 1, "b"
	if _, err := offlineDeclaration(p, m, c, manualArtifact); err == nil {
		t.Fatal("wrong initial slot accepted")
	}
}

func TestOfflineSeedCompilerFailureStaysDataFailure(t *testing.T) {
	p, _ := parseOfflineSeedPlan([]byte(offlinePlanLiteral))
	m, runs := prepareTest(t, []Input{{p.Compiler.Sources[0], strings.NewReader("ads.example\n")}})
	if _, err := compileSeed(p, m, runs, strings.NewReader("ads.example.\tallow\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("unsupported manual rule accepted")
	}
	var endpoints [MaxSources]io.Writer
	endpoints[0] = shortWriter{}
	if _, err := Prepare([]Input{{p.Compiler.Sources[0], strings.NewReader("ads.example\n")}}, endpoints); err == nil {
		t.Fatal("partial local run accepted")
	}
}

func TestOfflineSeedOriginLimit(t *testing.T) {
	p, err := parseOfflineSeedPlan([]byte(offlinePlanLiteral))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{47, 48} {
		name := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", n)
		m, runs := prepareTest(t, []Input{{p.Compiler.Sources[0], strings.NewReader(name + "\n")}})
		c, err := compileSeed(p, m, runs, strings.NewReader(""), io.Discard, io.Discard)
		if n == 47 && (err != nil || c.Records != 1) || n == 48 && (err == nil || c != (Candidate{})) {
			t.Fatal(n, err)
		}
	}
}

func FuzzOfflineSeedPlan(f *testing.F) {
	f.Add([]byte(offlinePlanLiteral))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > workerFrameLimit+1 {
			return
		}
		p, err := parseOfflineSeedPlan(raw)
		if err != nil {
			return
		}
		encoded, err := json.Marshal(p)
		if err != nil || !bytes.Equal(encoded, raw) || p.Version != 1 || p.Compiler.RPZSlot != "a" || !p.Compiler.valid() || !receiptDigest(p.Policy) {
			t.Fatal("invalid plan admitted")
		}
	})
}
