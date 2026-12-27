// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// The controller has already paired transaction IDs on both links. Read
// one NSD DNSKEY response with that ID zeroed for comparison across retries.
func scopeDNSKEY(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 5 || (args[0] != "forward" && args[0] != "recursive") {
		return errors.New("usage: scope-dnskey forward|recursive ANCHOR SHA256 START_UTC END_UTC")
	}
	trust, err := loadReferenceTrust(args[1], args[2], args[3], args[4])
	if err != nil {
		return err
	}
	const size = 195
	w, err := io.ReadAll(io.LimitReader(in, size+1))
	if err != nil || len(w) != size {
		return errors.New("wrong DNSKEY response size")
	}
	if err := checkScopeDNSKEY(w, trust, args[0] == "forward"); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%x\n", sha256.Sum256(w))
	return err
}

func checkScopeDNSKEY(w []byte, trust *referenceTrust, forward bool) error {
	header := []byte{0, 0, 0x84, 0, 0, 1, 0, 2, 0, 0, 0, 1}
	if forward {
		header[2] |= 1
	}
	question := append([]byte(referenceApex), 0, 48, 0, 1)
	prefix := append(header, question...)
	if !bytes.HasPrefix(w, prefix) {
		return errors.New("unexpected DNSKEY header or question")
	}
	key := append([]byte{1, 1, 3, 15}, trust.key...)
	end, err := authoritySet(w, len(prefix), referenceApex, 48, string(key), trust)
	if err != nil {
		return err
	}
	if !bytes.Equal(w[end:], []byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0}) {
		return errors.New("unexpected DNSKEY OPT or trailing data")
	}
	return nil
}
