// SPDX-License-Identifier: BSD-3-Clause
// Development-only M1 collector filesystem and scheduler measurements.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"time"
)

const (
	slotCount = 2048
	spacing   = 2 * time.Millisecond
)

type streamTiming struct {
	Slots    int   `json:"slots"`
	Expired  int   `json:"expired_at_observation"`
	MaxLagNS int64 `json:"max_lag_ns"`
}

type pacing struct {
	Platform string          `json:"platform"`
	SlotNS   int64           `json:"slot_ns"`
	Streams  [8]streamTiming `json:"streams"`
}

func measurePacing(now func() time.Time, sleep func(time.Duration)) pacing {
	result := pacing{Platform: runtime.GOOS + "/" + runtime.GOARCH, SlotNS: int64(spacing)}
	start := now()
	for slot := range slotCount {
		due := start.Add(time.Duration(slot) * spacing)
		lag := now().Sub(due)
		for lag < 0 {
			sleep(-lag)
			lag = now().Sub(due)
		}
		stream := &result.Streams[slot%len(result.Streams)]
		stream.Slots++
		if lag >= spacing {
			stream.Expired++
		}
		stream.MaxLagNS = max(stream.MaxLagNS, lag.Nanoseconds())
	}
	return result
}

type capacity struct {
	Platform       string `json:"platform"`
	AvailableBytes uint64 `json:"available_bytes"`
	AvailableFiles uint64 `json:"available_files"`
	RequiredBytes  uint64 `json:"required_bytes"`
	RequiredFiles  uint64 `json:"required_files"`
	ReadOnly       bool   `json:"read_only"`
	QuotasEnabled  bool   `json:"quotas_enabled"`
}

func availableBytes(blockSize uint32, blocks int64) (uint64, error) {
	if blockSize == 0 || blocks < 0 || uint64(blocks) > math.MaxUint64/uint64(blockSize) {
		return 0, errors.New("unusable filesystem block counts")
	}
	return uint64(blockSize) * uint64(blocks), nil
}

func run(args []string, out io.Writer) error {
	encode := json.NewEncoder(out)
	if len(args) == 1 && args[0] == "pace" {
		return encode.Encode(measurePacing(time.Now, time.Sleep))
	}
	if len(args) != 4 || args[0] != "capacity" {
		return errors.New("usage: m1-collector-check pace | capacity MOUNT REQUIRED_BYTES REQUIRED_FILES")
	}
	requiredBytes, err := strconv.ParseUint(args[2], 10, 64)
	if err != nil || requiredBytes == 0 {
		return errors.New("required bytes must be a positive integer")
	}
	requiredFiles, err := strconv.ParseUint(args[3], 10, 64)
	if err != nil || requiredFiles == 0 {
		return errors.New("required files must be a positive integer")
	}
	result, err := volumeCapacity(args[1])
	if err != nil {
		return err
	}
	result.RequiredBytes, result.RequiredFiles = requiredBytes, requiredFiles
	return reportCapacity(encode, result)
}

func reportCapacity(encode *json.Encoder, result capacity) error {
	if err := encode.Encode(result); err != nil {
		return err
	}
	if result.ReadOnly || result.AvailableBytes < result.RequiredBytes || result.AvailableFiles < result.RequiredFiles {
		return errors.New("read-only mount or insufficient bytes or file nodes")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
