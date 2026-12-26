// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func testScopeObservations(t *testing.T, baseArgs []string, cases []scopeCase, files map[string][]byte, trust *referenceTrust) {
	path := filepath.Join(t.TempDir(), "observations.csv")
	const uncertainty = 50
	var rows [][]string
	rows = append(rows, strings.Split("transport,case,start_us,query_us,reply_us,end_us,query_sha256,reply_sha256", ","))
	expected := make(map[string]string)
	for j, transport := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
		var windows strings.Builder
		windows.WriteString("case,start_us,end_us\n")
		for i, c := range cases {
			begin := trust.start.UnixMicro() + int64(j*3600+i*10)*1_000_000
			end := begin + 10_000_000
			stem := transport + "-" + c.id
			rows = append(rows, []string{transport, c.id, fmt.Sprint(begin), fmt.Sprint(begin + 100), fmt.Sprint(begin + 500), fmt.Sprint(end),
				fmt.Sprintf("%x", sha256.Sum256(files[stem+".query"])), fmt.Sprintf("%x", sha256.Sum256(files[stem+".reply"]))})
			fmt.Fprintf(&windows, "%s,%d,%d\n", c.id, begin, end)
		}
		expected[transport] = fmt.Sprintf("%x", sha256.Sum256([]byte(windows.String())))
	}
	check := func(rows [][]string, bound, pin string, accept bool) {
		t.Helper()
		var text, receipt bytes.Buffer
		w := csv.NewWriter(&text)
		if err := w.WriteAll(rows); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, text.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		if pin == "" {
			pin = fmt.Sprintf("%x", sha256.Sum256(text.Bytes()))
		}
		args := append(slices.Clone(baseArgs), "--observations", path, pin, bound)
		err := run(args, &receipt)
		if !accept {
			if err == nil || receipt.Len() != 0 {
				t.Fatalf("unexpected completion %v %s", err, &receipt)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ Timing scopeTiming }
		if err := json.Unmarshal(receipt.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		data := result.Timing
		if data.Hash != pin || data.ErrorUS != uncertainty || len(data.Lanes) != 4 {
			t.Fatal(&receipt)
		}
		for name, digest := range expected {
			lane := data.Lanes[name]
			if lane == nil || lane.WindowsHash != digest || lane.OpeningToDeniedMaxUS != 10_000_100 || lane.MinimumOpeningTTL != 12 {
				t.Fatal(&receipt)
			}
		}
	}
	check(rows, "50", "", true)
	check(rows, "50", "incorrect", false)
	check(rows, "9223372036854775807", "", false)
	check(rows[:len(rows)-1], "50", "", false)
	for _, tc := range []struct {
		desc     string
		row, col int
		value    string
	}{
		{"switched lane", 1, 0, "udp6"},
		{"switched case", 2, 1, "deny-cold"},
		{"gap", 2, 2, fmt.Sprint(trust.start.UnixMicro() + 10_000_001)},
		{"crosses opening boundary", 1, 3, fmt.Sprint(trust.start.UnixMicro() + 49)},
		{"ambiguous query and reply", 1, 4, fmt.Sprint(trust.start.UnixMicro() + 200)},
		{"reply reaches window end", 1, 4, fmt.Sprint(trust.start.UnixMicro() + 10_000_000 - 50)},
		{"outside signed interval", len(rows) - 1, 5, fmt.Sprint(trust.end.UnixMicro() + 1)},
		{"wrong query", 3, 6, rows[2][6]},
		{"wrong reply", 4, 7, rows[3][7]},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			copyRows := slices.Clone(rows)
			copyRows[tc.row] = slices.Clone(rows[tc.row])
			copyRows[tc.row][tc.col] = tc.value
			check(copyRows, "50", "", false)
		})
	}
	// The opening TTLs are 250. Stretch only the opening window by 239 s,
	// shifting later cases intact: 249 s elapsed plus the tick reserve fails.
	stretched := slices.Clone(rows)
	for i := 1; i <= len(cases); i++ {
		stretched[i] = slices.Clone(rows[i])
		for j := 2; j <= 5; j++ {
			if i == 1 && j != 5 {
				continue
			}
			n, err := strconv.ParseInt(rows[i][j], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			stretched[i][j] = fmt.Sprint(n + 239_000_000)
		}
	}
	check(stretched, "50", "", false)
}
