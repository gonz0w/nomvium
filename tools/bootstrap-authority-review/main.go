// SPDX-License-Identifier: BSD-3-Clause
// Read-only provenance diagnostic. Never grants native bootstrap admission.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/gonz0w/nomvium/tools/internal/bootstrapauthority"
)

type auditResult struct {
	Construction         *bootstrapauthority.ConstructionObservation    `json:"construction_observation,omitempty"`
	AuditMedia           *bootstrapauthority.AuditMediaReport           `json:"audit_media,omitempty"`
	PatchMediaSHA256     string                                         `json:"patch_media_sha256,omitempty"`
	InstallerMediaSHA256 string                                         `json:"installer_media_sha256,omitempty"`
	InstallerBootSHA256  string                                         `json:"installer_boot_sha256,omitempty"`
	Mode                 string                                         `json:"mode"`
	InstalledKeys        bool                                           `json:"installed_keys"`
	VerifyNS             int64                                          `json:"verify_ns"`
	InventoryNS          int64                                          `json:"inventory_ns"`
	CompareNS            int64                                          `json:"compare_ns"`
	ElapsedNS            int64                                          `json:"elapsed_ns"`
	Report               bootstrapauthority.BundleReport                `json:"report"`
	InstalledObjects     int                                            `json:"installed_objects"`
	ArchiveMembers       int                                            `json:"archive_members"`
	ExpandedBytes        int64                                          `json:"expanded_bytes"`
	InstalledCompared    bool                                           `json:"installed_compared"`
	Error                string                                         `json:"error,omitempty"`
	ComparisonFailure    *bootstrapauthority.InstalledComparisonFailure `json:"comparison_failure,omitempty"`
}

func run(entry time.Time, result *auditResult) (err error) {
	ctx, cancel := context.WithDeadline(context.Background(), entry.Add(120*time.Second))
	defer cancel()
	var directory string
	var base, patch []byte
	var e error
	native := false
	construction := false
	mediaOutput := ""
	if len(os.Args) == 2 && (os.Args[1] == "--native-audit" || os.Args[1] == "--native-construction-audit") {
		native = true
		result.Mode = "native-read-only-audit"
		directory = "/var/dns-lab-bootstrap-input"
		if os.Args[1] == "--native-construction-audit" {
			construction = true
			result.Mode = "native-construction-read-only-audit"
			directory = "/home/nomvium-bootstrap-input"
		}
		base, patch, e = bootstrapauthority.ReadInstalledKeys()
		result.InstalledKeys = e == nil
	} else if ((len(os.Args) == 5 && (os.Args[1] == "--review" || os.Args[1] == "--review-sources") || len(os.Args) == 6 && (os.Args[1] == "--prepare-media" || os.Args[1] == "--prepare-patch-media")) || len(os.Args) == 7 && os.Args[1] == "--prepare-audit-media") && runtime.GOOS != "openbsd" {
		result.Mode = "host-signature-review"
		if os.Args[1] == "--prepare-media" || os.Args[1] == "--prepare-patch-media" || os.Args[1] == "--prepare-audit-media" {
			result.Mode = "host-fixed-installer-media"
			index := 5
			if os.Args[1] == "--prepare-audit-media" {
				index = 6
			}
			mediaOutput, e = filepath.Abs(os.Args[index])
			if e != nil {
				return e
			}
			if e = os.Mkdir(mediaOutput, 0700); e != nil {
				return e
			}
		}
		directory, e = filepath.Abs(os.Args[2])
		if e == nil {
			directory, e = filepath.EvalSymlinks(directory)
		}
		if e == nil {
			base, e = readReviewKey(os.Args[3])
		}
		if e == nil {
			patch, e = readReviewKey(os.Args[4])
		}
	} else {
		return errors.New("usage: bootstrap-authority-review --review/--review-sources BUNDLE BASEKEY SYSPATCHKEY, --prepare-media/--prepare-patch-media BUNDLE BASEKEY SYSPATCHKEY NEW_DIRECTORY, --prepare-audit-media BUNDLE BASEKEY SYSPATCHKEY AUDIT_IMAGE NEW_DIRECTORY (host); or --native-audit/--native-construction-audit (fixed disposable OpenBSD fixture)")
	}
	if e != nil {
		return e
	}
	stage := time.Now()
	verify := bootstrapauthority.VerifyBundle
	if construction || os.Args[1] == "--prepare-audit-media" || os.Args[1] == "--review-sources" {
		verify = bootstrapauthority.VerifyBundleSources
	}
	bundle, report, e := verify(directory, base, patch, ctx.Err)
	result.Report = report
	result.VerifyNS = time.Since(stage).Nanoseconds()
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, bundle.Close()) }()
	if mediaOutput != "" {
		if os.Args[1] == "--prepare-audit-media" {
			result.Mode = "host-fixed-construction-audit-media"
			media, e := bundle.WriteConstructionAuditMedia(filepath.Join(mediaOutput, "patch.iso"), os.Args[5], ctx.Err)
			media.SourceLineage = report.SourceLineage
			result.AuditMedia = &media
			return e
		}
		if os.Args[1] == "--prepare-patch-media" {
			result.Mode = "host-fixed-patch-media"
			result.PatchMediaSHA256, e = bundle.WritePatchMedia(filepath.Join(mediaOutput, "patch.iso"), ctx.Err)
			return e
		}
		result.InstallerMediaSHA256, e = bundle.WriteInstallerMedia(filepath.Join(mediaOutput, "install.iso"), ctx.Err)
		if e != nil {
			return e
		}
		result.InstallerBootSHA256, e = bundle.WriteInstallerBoot(filepath.Join(mediaOutput, "miniroot79.img"), ctx.Err)
		return e
	}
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
		if construction {
			observation, observedErr := inventory.ObserveConstructionInputs(installed, ctx.Err)
			result.Construction = &observation
			e = observedErr
		} else {
			e = inventory.CheckInstalled(installed, ctx.Err)
		}
		if e != nil {
			_ = errors.As(e, &result.ComparisonFailure)
		}
		result.CompareNS = time.Since(stage).Nanoseconds()
		closeErr := installed.Close()
		if e != nil || closeErr != nil {
			return errors.Join(e, closeErr)
		}
		result.InstalledCompared = !construction
	}
	return ctx.Err()
}

// Developer review keys are bounded regular bytes too; a supplied FIFO must not
// block the immutable diagnostic window before verification even begins.
func readReviewKey(name string) (data []byte, err error) {
	f, e := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 1024 {
		return nil, errors.New("review key file bound/type")
	}
	data, e = io.ReadAll(io.LimitReader(f, 1025))
	if e != nil || len(data) > 1024 {
		return nil, errors.Join(errors.New("review key read bound"), e)
	}
	return data, nil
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
