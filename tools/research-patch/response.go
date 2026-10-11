// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-response.patch
var responsePatch []byte

// ResponseTimerFoundation adds pending response/delay timer placements to the
// cumulative partial research patch. It establishes no native resolver support.
func ResponseTimerFoundation() ([]byte, Plan) {
	_, plan := PendingLifetimeFoundation()
	plan.PatchSHA256 = serviceDigest("de2739edcfac1f11fef47030b828e9166930964ab4fd9384cf2c317058f49de5")
	for name, after := range map[string]string{
		"services/outside_network.c": "e0ebc3762ca91bf3facd821167351f99677286c2c77467131d8d434566c6d294",
		"util/netevent.c":            "2ae6987801144a9cb4382ecbef7061be477012fbe7923309730d8707296f760c",
		"util/netevent.h":            "d4328eb8d45f4e2b0b0ef3e971c4bb40344788185c3b760a23da0743b0b9745a",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), responsePatch...), plan
}
