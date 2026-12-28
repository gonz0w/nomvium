// SPDX-License-Identifier: BSD-3-Clause
//go:build (openbsd || darwin) && nomvium_installer_lab && nomvium_handoff_lab && !nomvium_publisher

package adminauth

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestHandoffBindsOpticalAndManagementInputs(t *testing.T) {
	instance := [32]byte{1}
	raw := []byte("nomvium-owner-policy-v1\nprincipal=admin\nreference=lab-owner\nincarnation=lab-010000000000000000000000\nzone=lan\tprivate.lab.example.\tforward\n")
	cat := []byte("NVFILTER2\nads.lab.example.\t01\tfeed\nexcept.lab.example.\t01\texcept\nprivate.lab.example.\t01\tprotected\n")
	zone := []byte("$ORIGIN nomvium-rpz-a.\n$TTL 60\n@ IN SOA localhost. hostmaster.localhost. ( 1 60 60 86400 60 )\n@ IN NS localhost.\nads.lab.example CNAME .\n")
	files, ok := HandoffInputs(raw, instance, cat, zone)
	if !ok || len(files) != 8 || !bytes.Equal(files[4].Bytes, cat) || !bytes.Equal(files[7].Bytes, raw) {
		t.Fatal("expected bound seed")
	}
	var p filterPolicy
	var d filterSeedDeclaration
	if json.Unmarshal(files[0].Bytes, &p) != nil || json.Unmarshal(files[3].Bytes, &d) != nil || !d.valid(&p, publisherDigest(files[0].Bytes)) || d.Catalog.SHA256 != publisherDigest(cat) {
		t.Fatal("unbound declaration")
	}
	for _, b := range [][]byte{raw, cat, zone} {
		for i := range b {
			b[i] ^= 1
			if _, ok := HandoffInputs(raw, instance, cat, zone); ok {
				t.Fatal("accepted changed input", i)
			}
			b[i] ^= 1
		}
	}
	if _, ok := HandoffInputs(raw, [32]byte{2}, cat, zone); ok {
		t.Fatal("wrong instance")
	}
}

func TestHandoffControlsStopAtFailure(t *testing.T) {
	ids := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8}
	for _, kind := range []string{"success", "order", "error", "reply", "standby", "trailing", "write"} {
		for at := range ids {
			stream := bytes.Clone(ids)
			if kind == "order" {
				stream[at]++
			}
			if kind == "trailing" {
				stream = append(stream, 10)
			}
			calls := 0
			var output bytes.Buffer
			var w io.Writer = &output
			if kind == "write" {
				w = io.MultiWriter(&output, failingHandoffWriter{})
			}
			ok := HandoffControls(bytes.NewReader(stream), w, func(args []string) ([]byte, error) {
				i := calls
				calls++
				if args[1] != "/root/guard.conf" || (i == 8) != (args[2] == "local_zone_remove") {
					t.Fatal("unexpected guard command", args)
				}
				if i == at && kind == "error" {
					return nil, io.ErrClosedPipe
				}
				if i == at && kind == "reply" {
					return []byte("no\n"), nil
				}
				switch i {
				case 4:
					standby := "no serial"
					if kind == "standby" {
						standby = "serial 2"
					}
					return []byte("nomvium-rpz-a.\tserial 1\nnomvium-rpz-b.\t" + standby + "\n"), nil
				case 7:
					return []byte("ok removed 0 rrsets, 0 messages and 0 key entries\n"), nil
				}
				return []byte("ok\n"), nil
			})
			want := 9
			switch kind {
			case "order":
				want = at
			case "error", "reply":
				want = at + 1
			case "standby":
				want = 5
			case "write":
				want = 1
			}
			if ok != (kind == "success") || calls != want || ok && !strings.Contains(output.String(), "serial 1") {
				t.Fatal(kind, at, calls, ok)
			}
		}
	}
}

type failingHandoffWriter struct{}

func (failingHandoffWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }
