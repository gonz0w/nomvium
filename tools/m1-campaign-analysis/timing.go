// SPDX-License-Identifier: BSD-3-Clause
package main

import "slices"

const (
	streams     = 8
	aggregate   = streams
	minuteSlots = 30_000
	armSlots    = 900_000
	soakSlots   = 43_200_000
	deadlineUS  = 2_000_000
	window      = 1 + deadlineUS/2000
)

var groupNames = [streams + 1]string{"udp4/cached", "udp4/private", "udp6/cached", "udp6/private", "tcp4/cached", "tcp4/private", "tcp6/cached", "tcp6/private", "aggregate"}

const (
	okReply = iota
	wrong
	timedOut
	unsent
)

type record struct {
	slot, sent, ended uint32
	status            byte
}

type counts struct {
	Scheduled uint32 `json:"scheduled"`
	Attempted uint32 `json:"attempted"`
	Replies   uint32 `json:"replies"`
	OK        uint32 `json:"ok"`
	Wrong     uint32 `json:"wrong"`
	Timeout   uint32 `json:"timeout"`
	Unsent    uint32 `json:"unsent"`
	Late      uint32 `json:"late_sent"`
	maxSend   uint32
}

func (c *counts) add(r record) {
	c.Scheduled++
	if r.status == unsent {
		c.Unsent++
		return
	}
	c.Attempted++
	if r.sent > 0 {
		c.Late++
		c.maxSend = max(c.maxSend, r.sent)
	}
	if r.status == timedOut {
		c.Timeout++
		return
	}
	c.Replies++
	if r.status == okReply {
		c.OK++
	} else {
		c.Wrong++
	}
}

type latency struct {
	P50 uint32 `json:"p50"`
	P95 uint32 `json:"p95"`
	P99 uint32 `json:"p99"`
	Max uint32 `json:"max"`
}

type summary struct {
	counts
	MaxSend *uint32  `json:"max_send_lag_us"`
	Latency *latency `json:"successful_latency_us"`
}

func summarize(c counts, l *latency) summary {
	s := summary{counts: c, Latency: l}
	if c.Attempted > 0 {
		s.MaxSend = &c.maxSend
	}
	return s
}

func rank(n uint32, percent uint64) uint32 {
	return uint32((uint64(n)*percent + 99) / 100)
}

func sortedLatency(values []uint32) *latency {
	n := uint32(len(values))
	if n == 0 {
		return nil
	}
	slices.Sort(values)
	return &latency{values[rank(n, 50)-1], values[rank(n, 95)-1], values[rank(n, 99)-1], values[n-1]}
}

func histogramLatency(bins []uint32, n uint32) *latency {
	if n == 0 {
		return nil
	}
	ranks := [4]uint32{rank(n, 50), rank(n, 95), rank(n, 99), n}
	var values [4]uint32
	var seen uint32
	next := 0
	for us, count := range bins {
		seen += count
		for seen >= ranks[next] {
			values[next] = uint32(us)
			next++
			if next == len(ranks) {
				return &latency{values[0], values[1], values[2], values[3]}
			}
		}
	}
	panic("latency histogram and successful count disagree")
}

type group struct {
	whole, minute counts
	bins          []uint32
	values        []uint32
}

type metrics [streams + 1]group

func newMetrics() *metrics {
	var m metrics
	for i := range m {
		size := minuteSlots / streams
		if i == aggregate {
			size = minuteSlots
		}
		m[i].bins = make([]uint32, deadlineUS+1)
		m[i].values = make([]uint32, 0, size)
	}
	return &m
}

func (m *metrics) reset() {
	for i := range m {
		g := &m[i]
		clear(g.bins)
		g.whole, g.minute = counts{}, counts{}
		g.values = g.values[:0]
	}
}

func (m *metrics) add(r record) {
	for _, index := range [2]int{int(r.slot % streams), aggregate} {
		g := &m[index]
		g.whole.add(r)
		g.minute.add(r)
		if r.status == okReply {
			g.bins[r.ended]++
			g.values = append(g.values, r.ended)
		}
	}
}

type groups map[string]summary

func (m *metrics) finishMinute() groups {
	out := make(groups)
	for i := range m {
		g := &m[i]
		out[groupNames[i]] = summarize(g.minute, sortedLatency(g.values))
		g.values = g.values[:0]
		g.minute = counts{}
	}
	return out
}

func (m *metrics) finishInterval() groups {
	out := make(groups)
	for i := range m {
		g := &m[i]
		out[groupNames[i]] = summarize(g.whole, histogramLatency(g.bins, g.whole.OK))
	}
	return out
}
