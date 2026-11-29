// SPDX-License-Identifier: BSD-3-Clause
package adminauth

import (
	"testing"
	"time"
)

func TestFilterStartupRetainsPartialAndRefusesBeforeOpen(t *testing.T) {
	if i, e := prepareInstalledFilterPublisher(nil, nil, nil, time.Now().Add(time.Minute), 1); i != nil || e != ErrNativeQualification {
		t.Fatal("missing authority")
	}
	for _, fail := range []string{"entry", "installation", "root", "profile"} {
		t.Run(fail, func(t *testing.T) {
			var entry publisherEntryQualification = &entryQualificationFixture{}
			install, e := acceptPublisherInstallation(newInstallFixture(), entry)
			if e != nil {
				t.Fatal(e)
			}
			s, _ := newFilterStoreFixture(t)
			bound := publisherRoleBound{data: 4096, stack: 4096, nofile: 64, other: 4096, entry: 12288}
			q := &filterQualificationFixture{envelope: filterResourceEnvelope{p: bound, updater: bound, helper: bound, fixed: publisherFixedResources{resolver: 4096, authority: 4096, owner: 4096}}, fail: fail == "profile"}
			calls := 0
			source := filterStartupSource{installation: func() (*publisherInstallation, error) {
				calls++
				if fail == "installation" {
					return install, ErrUnavailable
				}
				return install, nil
			}, root: func() (*filterStore, error) {
				calls++
				if fail == "root" {
					return s, ErrUnavailable
				}
				return s, nil
			}}
			if fail == "entry" {
				entry = nil
			}
			var cell filterInvocationCell
			i, e := cell.prepare(entry, q, &filterNativeFixture{}, time.Now().Add(time.Minute), 100000, source)
			if e == nil || i == nil || cell.retained.Load() != i || !cell.attempted.Load() {
				t.Fatal("lost invocation")
			}
			if fail == "entry" && calls != 0 || fail != "entry" && i.installation != install || (fail == "root" || fail == "profile") && i.root != s {
				t.Fatal("partial ownership discarded")
			}
			if _, e = cell.prepare(entry, q, &filterNativeFixture{}, time.Now().Add(time.Minute), 100001, source); e != ErrUnavailable {
				t.Fatal("replacement allowed")
			}
		})
	}
}
func TestFilterStartupBindsResolverAfterRoot(t *testing.T) {
	entry := &entryQualificationFixture{}
	installation, e := acceptPublisherInstallation(newInstallFixture(), entry)
	if e != nil {
		t.Fatal(e)
	}
	s, _ := newFilterStoreFixture(t)
	bound := publisherRoleBound{data: 4096, stack: 4096, nofile: 64, other: 4096, entry: 12288}
	q := &filterQualificationFixture{envelope: filterResourceEnvelope{p: bound, updater: bound, helper: bound, fixed: publisherFixedResources{resolver: 4096, authority: 4096, owner: 4096}}}
	opened := false
	var cell filterInvocationCell
	i, e := cell.prepare(entry, q, nil, time.Now().Add(time.Minute), 100000, filterStartupSource{
		installation: func() (*publisherInstallation, error) { return installation, nil },
		root:         func() (*filterStore, error) { opened = true; return s, nil },
		native: func(actual *filterStore) (filterNative, error) {
			if !opened || actual != s {
				t.Fatal("native prebound a different root")
			}
			return &filterResolverNative{root: actual, settlement: &filterSettlementFixture{}}, nil
		},
	})
	if e != nil || i == nil || i.root != s || i.native.(*filterResolverNative).root != s || cell.retained.Load() != i {
		t.Fatalf("fixed resolver composition failed %v", e)
	}
}
