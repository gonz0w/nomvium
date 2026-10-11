// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-send.patch
var sendPatch []byte

// SendBoundaryFoundation adds outgoing send boundary placements to the
// cumulative partial research patch. It establishes no native resolver support.
func SendBoundaryFoundation() ([]byte, Plan) {
	_, plan := SocketBindingFoundation()
	plan.PatchSHA256 = serviceDigest("c295cff76ff1521c7a986338843f75d157403955ecb833a1a3a5fe3acd1728cd")
	for name, after := range map[string]string{
		"services/outside_network.c": "7d75213e37e99944443f9fd2cfc41eb1dd695b716c704204cfa7b4825ef9af9e",
		"util/netevent.c":            "53d4e08794fee2e9b2c4ee71bdae81f49a41e36555ed0ca615452a9ac3f421c6",
		"util/netevent.h":            "89f1222e3b552dd44fd859037570d29f9283f76f80b10ccb92c543c43320578c",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), sendPatch...), plan
}
