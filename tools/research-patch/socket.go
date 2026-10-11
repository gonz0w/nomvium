// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-socket.patch
var socketPatch []byte

// SocketBindingFoundation adds outgoing socket binding placements to the
// cumulative partial research patch. It establishes no native resolver support.
func SocketBindingFoundation() ([]byte, Plan) {
	_, plan := ResponseTimerFoundation()
	plan.PatchSHA256 = serviceDigest("e2dd72b8b9040fa76a3e52ed4ce813f674566f416a94bbf53042e724a5f32c52")
	for name, after := range map[string]string{
		"services/outside_network.c": "3815d60542b7ef70874b42f449414eff4778bea503e3bab7389c05ca85bb5e9b",
		"util/netevent.c":            "1af78b80acc814c1357785c7f6ca2b1ed504b5abd3c2e3721e8a5ee7495b7ef3",
		"util/netevent.h":            "f565e4aa8005bc844c3beaeff1f263bd7258ea2c6445e8d58f15ade926229e4b",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), socketPatch...), plan
}
