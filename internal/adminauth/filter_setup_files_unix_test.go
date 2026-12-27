// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || darwin

package adminauth

import (
	"encoding/json"
	"testing"
)

type setupFilesFixture struct {
	*filterFilesFixture
	created []int
	fail    string
}

func (f *setupFilesFixture) createSeed(i int, mode uint32) (int, error) {
	name := seedOutputs()[i]
	if f.nodes[name] != nil {
		return -1, ErrUnavailable
	}
	f.created = append(f.created, i)
	f.nodes[name] = &filterNode{facts: verifierFacts{inode: uint64(500 + i), mode: 0100000 | mode, links: 1}}
	return f.open(name, false)
}
func (f *setupFilesFixture) write(fd int, b []byte) (int, error) {
	n := f.fd[fd]
	if f.fail == "short" {
		return 0, nil
	}
	n.data = append(n.data, b...)
	n.facts.size = int64(len(n.data))
	return len(b), nil
}
func (f *setupFilesFixture) sync(fd int) error {
	if f.fail == "sync" && f.fd[fd].facts.mode&0170000 == 0040000 {
		return ErrUnavailable
	}
	if f.fail == "readback" && f.fd[fd] == f.nodes[seedOutputs()[0]] {
		f.fd[fd].data[0]++
	}
	return nil
}
func TestStockSeedPlacement(t *testing.T) {
	for _, fault := range []string{"", "existing-config", "unknown-config", "manual", "mode", "previous", "stage", "short", "sync", "readback", "source"} {
		t.Run("setup-"+fault, func(t *testing.T) {
			setup := newFilterSetup()
			s, disk, initial, catalog, manual := stockSeedFixture(t)
			s.disk.closeLock()
			delete(disk.nodes, filterNames()[8])
			delete(disk.nodes, filterNames()[9])
			f := &setupFilesFixture{filterFilesFixture: disk, fail: fault}
			setup.root.disk.files = f
			p, pp, owner, net := stockConfigFixture(t)
			network, _ := json.Marshal(net)
			p.ClientScope = publisherDigest(network)
			conf, err := stockFilterConfiguration(p, pp, owner, net)
			if err != nil {
				t.Fatal(err)
			}
			p.ResolverConfig = publisherDigest(conf)
			policy, _ := json.Marshal(p)
			pub, _ := json.Marshal(pp)
			raw := []byte("nomvium-owner-policy-v1\nprincipal=admin\nreference=filter-admin\nincarnation=instance-a\nzone=lan\thome.arpa.\tforward\n")
			if fault == "source" {
				initial.Sources = nil
			}
			decl, _ := json.Marshal(filterSeedDeclaration{1, publisherDigest(policy), initial.Candidate.Catalog, initial.Manual, initial.Sources})
			add := func(name string, data []byte, mode uint32) {
				f.nodes[name] = &filterNode{data: data, facts: verifierFacts{size: int64(len(data)), mode: mode, inode: uint64(100 + len(f.nodes)), links: 1}}
			}
			add(filterNames()[3], policy, 0100600)
			for _, dir := range setup.directories {
				add(dir.path, nil, 0040755)
			}
			for i, data := range [][]byte{network, decl, []byte(catalog), []byte(manual), pub, raw} {
				mode := uint32(0100600)
				if i >= 4 {
					mode = 0100644
				}
				add(setup.inputs[i].path, data, mode)
			}
			switch fault {
			case "manual":
				add(setup.inputs[3].path, []byte("changed"), 0100600)
			case "mode":
				f.nodes[setup.inputs[1].path].facts.mode = 0100666
			case "previous":
				add(filterManualPath+".previous", nil, 0100600)
			case "stage":
				add(seedOutputs()[2]+".next", nil, 0100644)
			case "existing-config":
				add(filterControlConfig, conf, 0100644)
			case "unknown-config":
				add(filterControlConfig, []byte("unknown"), 0100644)
			}
			err = setup.prepare()
			if setup.prepare() == nil {
				t.Fatal("replayed preparation")
			}
			switch fault {
			case "", "existing-config":
				if err != nil || f.lockHeld || len(f.fd) != 0 || f.created[len(f.created)-1] != 4 {
					t.Fatal("placement", err, f.created, len(f.fd))
				}
				store, got, err := openInitialFilter(f)
				if err != nil || got.Candidate != initial.Candidate || got.Manual != initial.Manual || !store.disk.stateAbsent() {
					t.Fatal("missing enrollment or premature state", err)
				}
			case "short", "sync", "readback":
				if err == nil || len(f.created) == 0 || f.nodes[filterNames()[9]] != nil {
					t.Fatal("partial placement admitted")
				}
			default:
				if err == nil || len(f.created) != 0 {
					t.Fatal("unexpected seed effects")
				}
			}
		})
	}
}
