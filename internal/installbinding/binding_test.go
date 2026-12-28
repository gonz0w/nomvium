// SPDX-License-Identifier: BSD-3-Clause
package installbinding

import (
	"sync"
	"sync/atomic"
	"testing"
)

func assignment() Assignment {
	return Assignment{Digest{1}, Digest{2}, Digest{3}, Digest{4}, Digest{5}, Digest{6}, 7, 8, false}
}

func TestBoundGrant(t *testing.T) {
	a := assignment()
	for _, change := range []string{"valid", "instance", "kernel", "setup", "launcher", "catalog", "rpz", "root", "inode", "key", "nonce", "truncated", "extra", "reordered"} {
		t.Run(change, func(t *testing.T) {
			b := a
			key, sign := Issuer(a)
			switch change {
			case "instance":
				b.Instance[1]++
			case "kernel":
				b.Kernel[1]++
			case "setup":
				b.Setup[1]++
			case "launcher":
				b.Launcher[1]++
			case "catalog":
				b.Catalog[1]++
			case "rpz":
				b.RPZ[1]++
			case "root":
				b.Device++
			case "inode":
				b.Inode++
			case "key":
				key, _ = Issuer(a)
			case "reordered":
				b.Catalog, b.RPZ = b.RPZ, b.Catalog
			}
			n, check := Start(key, b)
			if change == "nonce" {
				n[0]++
			}
			sig := sign(n)
			if change == "truncated" {
				sig = sig[:63]
			}
			if change == "extra" {
				sig = append(sig, 0)
			}
			if check(sig) != (change == "valid") || check(sig) || sign(n) != nil {
				t.Fatal("incorrect admission or replay")
			}
			_, again := Start(key, b)
			if again(sig) {
				t.Fatal("signature carried across launches")
			}
		})
	}
}

func TestOneShot(t *testing.T) {
	a := assignment()
	key, sign := Issuer(a)
	n, check := Start(key, a)
	var grants, accepted atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if sig := sign(n); sig != nil {
				grants.Add(1)
				if check(sig) {
					accepted.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if grants.Load() != 1 || accepted.Load() != 1 {
		t.Fatal("concurrent issue")
	}
	if _, check := Start(key, Assignment{}); check != nil {
		t.Fatal("empty assignment")
	}
	_, sign = Issuer(a)
	if sign(Digest{}) != nil || sign(n) != nil {
		t.Fatal("invalid attempt reused")
	}
}

func TestStockWD0Binding(t *testing.T) {
	a := assignment()
	a.Device, a.Inode = 0, 2
	if _, ok := a.message(Digest{1}); ok {
		t.Fatal("clone accepted zero device")
	}
	a.StockWD0 = true
	key, sign := Issuer(a)
	if sign == nil {
		t.Fatal("missing installer issuer")
	}
	n, check := Start(key, a)
	if check == nil || !check(sign(n)) {
		t.Fatal("stock root refused")
	}
	for _, pair := range [][2]uint64{{0, 0}, {0, 3}, {1, 2}, {42, 2}} {
		a.Device, a.Inode = pair[0], pair[1]
		if _, ok := a.message(Digest{1}); ok {
			t.Fatal("wrong installer target")
		}
	}
}
