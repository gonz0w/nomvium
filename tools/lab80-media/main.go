// SPDX-License-Identifier: BSD-3-Clause

// Authenticate the fixed OpenBSD 8.0/amd64 release manifest before QEMU
// sees any boot media. Use the same disabled-login response as the prior lab.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gonz0w/nomvium/tools/internal/bootstrapauthority"
)

const baseKey = "untrusted comment: openbsd-80-base.pub\nRWSMSt0erHTctUxq2JDAgQRo64ztikp8JvQeiSPte3NZ0Geou0TkTEiE\n"
const manifest = "363a61a4ce9f55bf73db6acd4e42533b49210bf033b24da759190d4e8ba8dfa2"

func authenticate(signed []byte) (map[string]string, error) {
	if fmt.Sprintf("%x", sha256.Sum256(signed)) != manifest {
		return nil, errors.New("unexpected amd64 release manifest")
	}
	body, err := bootstrapauthority.VerifySignify([]byte(baseKey), signed)
	if err != nil {
		return nil, err
	}
	hashes, err := bootstrapauthority.Checksums(body)
	if err != nil {
		return nil, err
	}
	selected := map[string]string{"SHA256.sig": manifest}
	for _, name := range []string{"miniroot80.img", "INSTALL.amd64", "bsd", "bsd.mp", "bsd.rd", "base80.tgz"} {
		sum, ok := hashes[name]
		if !ok {
			return nil, errors.New("incomplete release")
		}
		selected[name] = hex.EncodeToString(sum[:])
	}
	return selected, nil
}

func main() {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	hashes, verifyErr := authenticate(data)
	if len(os.Args) != 1 || err != nil || verifyErr != nil {
		fmt.Fprintln(os.Stderr, "OpenBSD 8.0/amd64 media verification failed")
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(struct {
		Hashes   map[string]string
		Response string
	}{hashes, bootstrapauthority.InstallerResponse}) != nil {
		os.Exit(1)
	}
}
