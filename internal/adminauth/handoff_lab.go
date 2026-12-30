// SPDX-License-Identifier: BSD-3-Clause
//go:build (openbsd || darwin) && nomvium_installer_lab && nomvium_handoff_lab && !nomvium_publisher

package adminauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/gonz0w/nomvium/internal/filtering"
)

// The private root contains only synthetic filter files. Its policy is never
// authority for a publisher, updater, network listener or installed command.
const HandoffRoot = "/root/nomvium-filter-lab"

type HandoffFile struct {
	Path  string
	Bytes []byte
	Mode  os.FileMode
}

// HandoffInputs checks both products of the original, independently run
// producer. Only the optical catalog is passed to the retained compiler.
func HandoffInputs(policy []byte, instance [32]byte, catalog, zone []byte) ([]HandoffFile, bool) {
	incarnation := "lab-" + hex.EncodeToString(instance[:12])
	if instance == [32]byte{} || string(policy) != "nomvium-owner-policy-v1\nprincipal=admin\nreference=lab-owner\nincarnation="+incarnation+"\nzone=lan\tprivate.lab.example.\tforward\n" {
		return nil, false
	}
	owner, err := parseOwnerPolicy(policy)
	if err != nil {
		return nil, false
	}
	network := filterNetwork{Version: 1, Interfaces: []string{"10.2.3.1", "fd00::1"}, Clients: []string{"10.2.3.0/24", "fd00::/64"}}
	netData, err := json.Marshal(network)
	if err != nil {
		return nil, false
	}
	profile := publisherDigest(instance[:])
	source := filtering.Source{ID: "local", Format: "domains"}
	p := filterPolicy{Version: 1, Reference: owner.reference, Incarnation: incarnation, Profile: profile, ClientScope: publisherDigest(netData), ResolverMode: filtering.StockResolverMode, ResolverConfig: profile,
		UpdaterUID: 27002, UpdaterGID: 27002, UpdaterSHA256: profile, Sources: []filtering.EnrolledSource{{Source: source, URL: "https://feeds.example/list"}}, Private: []string{"private.lab.example."}, Infrastructure: []string{"ns.example."}}
	pp := publisherPolicy{Version: 1, Principal: owner.principal, Reference: owner.reference, Incarnation: incarnation, UID: 27001, GID: 27001,
		ManagementPolicy: publisherDigest(policy), ZoneID: "lan", Zone: "private.lab.example.", NS: "ns.private.lab.example.", RName: "hostmaster.private.lab.example.", NSAddress: "192.0.2.53",
		ZoneFile: "/var/nsd/zones/nomvium.zone", NSDConfig: "/var/nsd/etc/nsd.conf", ResolverConfig: "/var/unbound/etc/unbound.conf", ManagementExecutable: "/usr/local/libexec/nomvium-management", ManagementExecutableSHA256: profile, Profile: profile,
		Authority4: "127.0.0.1:5353", Authority6: "[::1]:5353", Resolver4: "127.0.0.1:53", Resolver6: "[::1]:53", TTL: 60, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}
	conf, err := stockFilterConfiguration(&p, &pp, owner, &network)
	if err != nil {
		return nil, false
	}
	p.ResolverConfig = publisherDigest(conf)
	pb, err := json.Marshal(p)
	if err != nil {
		return nil, false
	}
	authority, err := json.Marshal(pp)
	if err != nil {
		return nil, false
	}
	compiler, err := p.compilerPolicy()
	if err != nil {
		return nil, false
	}
	compiler.RPZSlot = "a"
	manual := []byte("except.lab.example.\texcept\n")
	var run, cat, rpz bytes.Buffer
	m, err := filtering.Prepare([]filtering.Input{{Source: source, Reader: strings.NewReader("ads.lab.example.\nexcept.lab.example.\nprivate.lab.example.\n")}}, [filtering.MaxSources]io.Writer{&run})
	if err != nil {
		return nil, false
	}
	c, err := filtering.Compile(compiler, m, []io.Reader{&run}, bytes.NewReader(manual), &cat, &rpz, 1)
	if err != nil || c.Records != 1 || !bytes.Equal(cat.Bytes(), catalog) || !bytes.Equal(rpz.Bytes(), zone) {
		return nil, false
	}
	declaration, err := json.Marshal(filterSeedDeclaration{1, publisherDigest(pb), c.Catalog, publisherDigest(manual), m.Sources})
	if err != nil {
		return nil, false
	}
	files := []HandoffFile{{filterNames()[3], pb, 0600}, {filterNames()[7], nil, 0600}}
	setup := newFilterSetup()
	for i, data := range [][]byte{netData, declaration, catalog, manual, authority, policy} {
		mode := os.FileMode(0600)
		if i >= 4 {
			mode = 0644
		}
		files = append(files, HandoffFile{setup.inputs[i].path, data, mode})
	}
	return files, true
}

// Run only in a dedicated child. No host filesystem access after chroot.
func HandoffWriter(prepare bool, instance [32]byte, in io.Reader, out io.Writer) bool {
	root, err := os.Lstat(HandoffRoot)
	if err != nil || root.Mode() != os.ModeDir|0700 || root.Sys().(*syscall.Stat_t).Uid != 0 || syscall.Chroot(HandoffRoot) != nil || os.Chdir("/") != nil {
		return false
	}
	now, err := os.Stat("/")
	if err != nil || !os.SameFile(root, now) {
		return false
	}
	if prepare && (newFilterSetup().prepare() != nil || enrollProtectedFilter() != nil) {
		return false
	}
	opened := new(resolverOwner).openStartupStore()
	if opened.err != nil || opened.store.policy.Profile != publisherDigest(instance[:]) || opened.prepareStartup(nil) != nil || !opened.guarded() {
		return false
	}
	s := opened.store
	first := s.state.Phase == "Prepared"
	if prepare {
		if !first || !s.ledgerCurrent() {
			return false
		}
		digest := sha256.Sum256(s.disk.staged)
		if !opened.guarded() || !opened.reject() {
			return false
		}
		n, err := out.Write(digest[:])
		return err == nil && n == len(digest)
	}
	var c filtering.Candidate
	if first {
		c = s.state.Initial.Candidate
		next := *s.state
		next.Phase = "Loading"
		if s.put(next) != nil || !s.writerCurrent() {
			return false
		}
	} else if s.state.Phase == "Clean" && s.state.AckGeneration == 1 && s.state.LastAttempt == 0 && s.state.LastSuccess == 0 {
		c = opened.current.candidate
	} else {
		return false
	}
	transcript, err := stockTranscript(c)
	if err != nil || c.Generation != 1 || c.Slot != "a" {
		return false
	}
	for i, cmd := range initialStockCommands() {
		if !opened.guarded() || !s.ledgerCurrent() || binary.Write(out, binary.BigEndian, byte(i)) != nil {
			return false
		}
		var size uint16
		if binary.Read(in, binary.BigEndian, &size) != nil || size == 0 || size > 512 {
			return false
		}
		reply := make([]byte, size)
		if _, err := io.ReadFull(in, reply); err != nil || !stockControlReply(cmd, reply, 1) || !opened.guarded() || !s.ledgerCurrent() {
			return false
		}
		recordStockReply(transcript, cmd, reply)
	}
	if first {
		if opened.seed.close() != nil {
			return false
		}
		opened.seed = nil
		if s.put(initialFilterAcknowledgement(*s.state, [32]byte(transcript.Sum(nil)))) != nil || !s.writerCurrent() {
			return false
		}
	}
	return s.ledgerCurrent() && opened.reject()
}

// Never accept a path or argument vector from the writer.
func HandoffControls(in io.Reader, out io.Writer, run func([]string) ([]byte, error)) bool {
	for i, c := range initialStockCommands() {
		var index byte
		if binary.Read(in, binary.BigEndian, &index) != nil || int(index) != i {
			return false
		}
		args, err := c.arguments(true)
		if err != nil {
			return false
		}
		args[1] = "/root/guard.conf"
		reply, err := run(args)
		if err != nil || !stockControlReply(c, reply, 1) || c.name == "serial" && !bytes.Contains(reply, []byte("nomvium-rpz-b.\tno serial\n")) {
			return false
		}
		if binary.Write(out, binary.BigEndian, uint16(len(reply))) != nil {
			return false
		}
		if n, err := out.Write(reply); err != nil || n != len(reply) {
			return false
		}
	}
	var extra [1]byte
	n, err := in.Read(extra[:])
	return n == 0 && err == io.EOF
}
