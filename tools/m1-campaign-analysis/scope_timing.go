// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

type scopeObservedExchange struct {
	queryHash, replyHash string
}

type scopeLaneTiming struct {
	exchanges            []scopeObservedExchange
	WindowsHash          string `json:"windows_sha256"`
	OpeningToDeniedMaxUS int64  `json:"opening_to_denied_max_us"`
	MinimumOpeningTTL    int64  `json:"minimum_opening_ttl_s"`
}

type scopeTiming struct {
	Hash    string                      `json:"observations_sha256"`
	ErrorUS int64                       `json:"clock_error_us"`
	Lanes   map[string]*scopeLaneTiming `json:"transports"`
}

// The signature window bounds all timestamps and arithmetic to the DNS epoch.
func loadScopeTiming(path, digest, errorUS string, trust *referenceTrust, cases []scopeCase) (*scopeTiming, error) {
	first, last := trust.start.UnixMicro(), trust.end.UnixMicro()
	uncertainty, err := strconv.ParseInt(errorUS, 10, 64)
	if err != nil || uncertainty < 0 || uncertainty > last-first {
		return nil, errors.New("invalid observation clock error")
	}
	raw, err := readPinnedFile(path, digest, 16<<10)
	if err != nil {
		return nil, err
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		return nil, err
	}
	header := []string{"transport", "case", "start_us", "query_us", "reply_us", "end_us", "query_sha256", "reply_sha256"}
	if len(rows) != 1+len(scopeTransports)*len(cases) || !slices.Equal(rows[0], header) {
		return nil, errors.New("expected the complete scope observation table")
	}
	rows = rows[1:]
	result := &scopeTiming{digest, uncertainty, make(map[string]*scopeLaneTiming)}
	for _, transport := range scopeTransports {
		lane := &scopeLaneTiming{}
		windows := sha256.New()
		fmt.Fprintln(windows, "case,start_us,end_us")
		var previousEnd, openingQuery int64
		for i, c := range cases {
			row := rows[0]
			rows = rows[1:]
			if row[0] != transport || row[1] != c.id {
				return nil, fmt.Errorf("expected observation for %s-%s", transport, c.id)
			}
			var times [4]int64
			for j, field := range row[2:6] {
				n, err := strconv.ParseInt(field, 10, 64)
				if err != nil || n < first || n > last {
					return nil, fmt.Errorf("%s-%s timestamp outside signature verification interval", transport, c.id)
				}
				times[j] = n
			}
			start, query, reply, end := times[0], times[1], times[2], times[3]
			if (i > 0 && start != previousEnd) || query-uncertainty < start || query+uncertainty >= reply-uncertainty || reply+uncertainty >= end {
				return nil, fmt.Errorf("%s-%s discontinuous window or ambiguous exchange timing", transport, c.id)
			}
			previousEnd = end
			switch {
			case openingCase(c.id):
				openingQuery = query
			case c.id == "deny-warm" || c.id == "guest":
				// Charging the entire opening exchange covers time before the
				// resolver emitted the reply. Reserve one further whole TTL tick.
				lane.OpeningToDeniedMaxUS = query - openingQuery + 2*uncertainty
				lane.MinimumOpeningTTL = lane.OpeningToDeniedMaxUS/1_000_000 + 2
			}
			fmt.Fprintf(windows, "%s,%d,%d\n", c.id, start, end)
			lane.exchanges = append(lane.exchanges, scopeObservedExchange{row[6], row[7]})
		}
		lane.WindowsHash = fmt.Sprintf("%x", windows.Sum(nil))
		result.Lanes[transport] = lane
	}
	return result, nil
}
