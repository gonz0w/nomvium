// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-reply.patch
var replyPatch []byte

// ReplyLookupFoundation adds outgoing reply lookup placements to the
// cumulative partial research patch. It establishes no native resolver support.
func ReplyLookupFoundation() ([]byte, Plan) {
	_, plan := SendBoundaryFoundation()
	plan.PatchSHA256 = serviceDigest("4a42eee7d306b94c4be9e4a820ed441171b8c7eaee80b11476495f5f3f94ecf2")
	for name, after := range map[string]string{
		"services/outside_network.c": "31d48fb536b1802a655b807fa6597cbf9cd030bffb0360511d792583acdf0a04",
		"util/netevent.c":            "f48081f247529141021b479888de2a9a77ed66c4ac57b1976c38fb7de6b9a49f",
		"util/netevent.h":            "c6e9c570e340d632eb0b93d77465dfc93eecac4533714e7680475a2724e5c9ec",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), replyPatch...), plan
}
