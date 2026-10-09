// SPDX-License-Identifier: BSD-3-Clause
// Bounded synthetic delay/loss peer, confined to the disposable native fixture.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

type retryTrial struct {
	Sequence int    `json:"sequence"`
	Stream   string `json:"stream"`
	Scenario string `json:"scenario"`
	Name     string `json:"name"`
}

type retryPeer struct {
	Received string `json:"received"`
	Sent     string `json:"sent"`
	Action   string `json:"action"`
	Wire     []byte `json:"wire"`
	Response []byte `json:"response"`
	address  *net.UDPAddr
	due      time.Time
}

type retrySample struct {
	retryTrial
	Started    string      `json:"started"`
	Completed  string      `json:"completed"`
	DurationUS int64       `json:"duration_us"`
	Request    []byte      `json:"request"`
	Wire       []byte      `json:"wire"`
	Answer     string      `json:"answer"`
	Error      string      `json:"error"`
	Upstream   []retryPeer `json:"upstream"`
}

func retryTrials() []retryTrial {
	var trials []retryTrial
	for round := 0; round < 2; round++ {
		for _, stream := range []string{"udp4", "tcp4", "udp6", "tcp6"} {
			hole := ""
			for _, scenario := range []string{"immediate", "delay-250", "delay-750", "drop-first", "blackhole", "cached-recovery", "flushed-recovery"} {
				sequence := len(trials) + 1
				qname := fmt.Sprintf("t%02d.retry.test.", sequence)
				if scenario == "blackhole" {
					hole = qname
				} else if scenario == "cached-recovery" || scenario == "flushed-recovery" {
					qname = hole
				}
				trials = append(trials, retryTrial{sequence, stream, scenario, qname})
			}
		}
	}
	return trials
}

func retryAction(scenario string, count int) (string, time.Duration) {
	switch scenario {
	case "blackhole":
		return "drop", 0
	case "drop-first":
		if count == 1 {
			return "drop", 0
		}
	case "delay-250":
		return "reply", 250 * time.Millisecond
	case "delay-750":
		return "reply", 750 * time.Millisecond
	}
	return "reply", 0
}

func retryClient(target endpoint, trial retryTrial, result chan<- retrySample) {
	start := time.Now()
	s := retrySample{retryTrial: trial, Started: start.UTC().Format(time.RFC3339Nano), Request: queryName(uint16(trial.Sequence), trial.Name)}
	conn, err := net.DialTimeout(target.network, target.address, 2*time.Second)
	if err == nil {
		defer conn.Close()
		err = conn.SetDeadline(start.Add(12 * time.Second))
		if err == nil {
			s.Wire, err = exchangeFrame(conn, s.Request, target.network[:3] == "tcp")
		}
	}
	if err == nil {
		s.Answer, err = answerName(s.Wire, uint16(trial.Sequence), trial.Name)
	}
	if err != nil {
		s.Error = err.Error()
	}
	s.Completed, s.DurationUS = stamp(), time.Since(start).Microseconds()
	result <- s
}

// The peer records reception and actual writes separately from the client result.
// Retain delayed writes even if the resolver has already returned SERVFAIL.
func retryExchange(peer *net.UDPConn, target endpoint, trial retryTrial) (retrySample, error) {
	result := make(chan retrySample, 1)
	go retryClient(target, trial, result)
	deadline := time.Now().Add(14 * time.Second)
	received := make([]retryPeer, 0)
	var completed *retrySample
	count := 0
	for time.Now().Before(deadline) {
		pending := false
		for i := range received {
			r := &received[i]
			if r.Action == "reply" && r.Sent == "" {
				if time.Now().Before(r.due) {
					pending = true
					continue
				}
				if _, err := peer.WriteToUDP(r.Response, r.address); err != nil {
					return retrySample{}, err
				}
				r.Sent = stamp()
			}
		}
		if completed == nil {
			select {
			case s := <-result:
				completed = &s
			default:
			}
		}
		if completed != nil && !pending {
			completed.Upstream = received
			return *completed, nil
		}
		if err := peer.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
			return retrySample{}, err
		}
		wire := make([]byte, 4097)
		n, addr, err := peer.ReadFromUDP(wire)
		if err != nil {
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				continue
			}
			return retrySample{}, err
		}
		wire = wire[:n]
		if len(received) >= 64 {
			return retrySample{}, errors.New("retry peer request bound")
		}
		r := retryPeer{Received: stamp(), Wire: wire, address: addr}
		qname, _, err := name(wire, 12)
		if err != nil {
			return retrySample{}, err
		}
		response, err := peerResponse(wire, qname)
		if err != nil {
			return retrySample{}, err
		}
		if qname != trial.Name {
			// Known earlier-trial requests can arrive after its client has finished.
			known := false
			for _, previous := range retryTrials() {
				if previous.Sequence < trial.Sequence && qname == previous.Name {
					known = true
				}
			}
			if !known {
				return retrySample{}, errors.New("nonfixture retry request")
			}
			r.Action = "late"
		} else {
			count++
			action, delay := retryAction(trial.Scenario, count)
			r.Action, r.due = action, time.Now().Add(delay)
			if action == "reply" {
				r.Response = response
			}
		}
		received = append(received, r)
	}
	return retrySample{}, errors.New("retry peer deadline")
}

func recordRetries(dir string) error {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 15554})
	if err != nil {
		return err
	}
	defer peer.Close()
	file, err := os.OpenFile(filepath.Join(dir, "retries.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	deadline := time.Now().Add(6 * time.Minute)
	for _, trial := range retryTrials() {
		token := fmt.Sprint(trial.Sequence)
		if err := marker(dir, "retry-pending", token); err != nil {
			return err
		}
		if err := waitMarker(dir, "retry-go", token, deadline); err != nil {
			return err
		}
		var target endpoint
		for _, candidate := range endpoints(false) {
			if candidate.stream == trial.Stream {
				target = candidate
			}
		}
		s, err := retryExchange(peer, target, trial)
		if err != nil {
			return err
		}
		if err := encoder.Encode(s); err != nil {
			return err
		}
		if err := marker(dir, "retry-done", token); err != nil {
			return err
		}
	}
	return file.Sync()
}
