// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// Check one normalized signed answer from the paired upstream captures.
// The controller checks the exact per-case question, generation and retries.
func scopeSigned(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 5 || (args[0] != "patched" && args[0] != "private" && args[0] != "privacy") {
		return errors.New("usage: scope-signed patched|private|privacy ANCHOR SHA256 START_UTC END_UTC")
	}
	trust, err := loadReferenceTrust(args[1], args[2], args[3], args[4])
	if err != nil {
		return err
	}
	w, err := io.ReadAll(io.LimitReader(in, 513))
	if err != nil || len(w) > 512 {
		return errors.New("invalid signed scope response size")
	}
	if err := checkScopeSigned(w, trust, args[0]); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%x\n", sha256.Sum256(w))
	return err
}

func checkScopeSigned(w []byte, trust *referenceTrust, mode string) error {
	if trust == nil || len(w) < 12 || w[0] != 0 || w[1] != 0 {
		return errors.New("missing anchor or invalid normalized response")
	}
	flags := uint16(0x8500)
	hosts := map[string]string{"load01": "192.0.2.1"}
	if mode == "privacy" {
		flags = 0x8400
	} else {
		hosts["load03"] = "192.0.2.3"
		if mode == "private" {
			hosts["local"], hosts["office"] = "10.58.4.9", "10.58.4.9"
			if bytes.HasPrefix(w[12:], []byte(wireName("local.secure.test.")+"\x00\x2b\x00\x01")) {
				return checkScopeDS(w, trust)
			}
		} else {
			hosts["load02"] = "192.0.2.2"
		}
	}
	for label, address := range hosts {
		want, err := questionRow(label+".secure.test.", "A", address)
		if err != nil {
			return err
		}
		if bytes.HasPrefix(w[12:], want.question) {
			return addressAuthority(w, trust, want, flags, false)
		}
	}
	return errors.New("unexpected signed scope question")
}

// local.secure.test. exists but has no DS. Its NSEC lists only A,
// RRSIG and NSEC and points to ns.secure.test. in the pinned zone.
func checkScopeDS(w []byte, trust *referenceTrust) error {
	header := []byte{0, 0, 0x85, 0, 0, 1, 0, 0, 0, 4, 0, 1}
	if !bytes.HasPrefix(w, header) {
		return errors.New("unexpected DS denial header")
	}
	owner := wireName("local.secure.test.")
	at, err := authoritySet(w, 12+len(owner)+4, referenceApex, 6, referenceSOA, trust)
	if err != nil {
		return err
	}
	nsec := wireName("ns.secure.test.") + "\x00\x06\x40\x00\x00\x00\x00\x03"
	at, err = authoritySet(w, at, owner, 47, nsec, trust)
	if err != nil {
		return err
	}
	if !bytes.Equal(w[at:], []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}) {
		return errors.New("unexpected DS denial OPT or trailing data")
	}
	return nil
}
