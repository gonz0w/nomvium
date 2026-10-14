// SPDX-License-Identifier: BSD-3-Clause
// Read-only provenance diagnostic. Never grants native bootstrap admission.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/gonz0w/nomvium/tools/internal/bootstrapauthority"
)

type auditResult struct {
	Mode              string                          `json:"mode"`
	InstalledKeys     bool                            `json:"installed_keys"`
	VerifyNS          int64                           `json:"verify_ns"`
	InventoryNS       int64                           `json:"inventory_ns"`
	CompareNS         int64                           `json:"compare_ns"`
	ElapsedNS         int64                           `json:"elapsed_ns"`
	Report            bootstrapauthority.BundleReport `json:"report"`
	InstalledObjects  int                             `json:"installed_objects"`
	ArchiveMembers    int                             `json:"archive_members"`
	ExpandedBytes     int64                           `json:"expanded_bytes"`
	InstalledCompared bool                            `json:"installed_compared"`
	Error             string                          `json:"error,omitempty"`
}

func run(entry time.Time, result *auditResult) (err error) {
	ctx, cancel := context.WithDeadline(context.Background(), entry.Add(120*time.Second))
	defer cancel()
	var directory string
	var base, patch []byte
	var e error
	native := false
	if len(os.Args) == 2 && os.Args[1] == "--native-audit" {
		native = true
		result.Mode = "native-read-only-audit"
		directory = "/var/dns-lab-bootstrap-input"
		base, patch, e = bootstrapauthority.ReadInstalledKeys()
		result.InstalledKeys = e == nil
	} else if len(os.Args) == 5 && os.Args[1] == "--review" && runtime.GOOS != "openbsd" {
		result.Mode = "host-signature-review"
		directory, e = filepath.Abs(os.Args[2])
		if e == nil {
			directory, e = filepath.EvalSymlinks(directory)
		}
		if e == nil {
			base, e = os.ReadFile(os.Args[3])
		}
		if e == nil {
			patch, e = os.ReadFile(os.Args[4])
		}
	} else {
		return errors.New("usage: bootstrap-authority-review --review BUNDLE BASEKEY SYSPATCHKEY (host), or --native-audit (fixed disposable OpenBSD fixture)")
	}
	if e != nil {
		return e
	}
	stage := time.Now()
	bundle, report, e := bootstrapauthority.VerifyBundle(directory, base, patch, ctx.Err)
	result.Report = report
	result.VerifyNS = time.Since(stage).Nanoseconds()
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, bundle.Close()) }()
	stage = time.Now()
	inventory, e := bundle.InstalledInventory(ctx.Err)
	result.InventoryNS = time.Since(stage).Nanoseconds()
	result.InstalledObjects = inventory.ObjectsCount()
	result.ArchiveMembers = inventory.Members
	result.ExpandedBytes = inventory.Expanded
	if e != nil {
		return e
	}
	if native {
		installed, e := os.OpenRoot("/")
		if e != nil {
			return e
		}
		stage = time.Now()
		e = inventory.CheckInstalled(installed, ctx.Err)
		result.CompareNS = time.Since(stage).Nanoseconds()
		closeErr := installed.Close()
		if e != nil || closeErr != nil {
			return errors.Join(e, closeErr)
		}
		result.InstalledCompared = true
	}
	return ctx.Err()
}
func main() {
	entry := time.Now()
	var result auditResult
	err := run(entry, &result)
	result.ElapsedNS = time.Since(entry).Nanoseconds()
	if err != nil {
		result.Error = err.Error()
		fmt.Fprintln(os.Stderr, err)
	}
	if e := json.NewEncoder(os.Stdout).Encode(result); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if err != nil {
		os.Exit(1)
	}
}
