// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-pending.patch
var pendingPatch []byte

// PendingLifetimeFoundation adds only pending creation/end and attempt metadata
// to the cumulative partial research patch. It establishes no native support.
func PendingLifetimeFoundation() ([]byte, Plan) {
	_, plan := InitialTimerFoundation()
	plan.PatchSHA256 = serviceDigest("bb152f927bcdacdc495f06b9f566361e55ed073847dacae99c0f09d2941dcf00")
	for name, after := range map[string]string{
		"services/outside_network.c": "2e00c7161994da19c494c725bf7dfcfb60d0349ef176ca323eb929b32c22774b",
		"services/outside_network.h": "5f47aebcbf8e8bd16dc418ecd7ef4685b148a8edb4f54eb1aa83c4d66378aaf3",
		"util/netevent.c":            "af9cbd8e62263674b317814e57ce333396859704486a79074a629784f0b61459",
		"util/netevent.h":            "3fc562f8fb9ae7d8253574069ca5f637849a29ee5056ecba9a40c8caaeba3241",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), pendingPatch...), plan
}
