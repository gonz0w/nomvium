// SPDX-License-Identifier: BSD-3-Clause
package researchpatch

import _ "embed"

//go:embed fixtures/udp-callback.patch
var callbackPatch []byte

// ServiceCallbackFoundation adds saved service callback/action placements to the
// cumulative partial research patch. It establishes no native resolver support.
func ServiceCallbackFoundation() ([]byte, Plan) {
	_, plan := ReplyLookupFoundation()
	plan.PatchSHA256 = serviceDigest("cd8e4c8ca568b927b686fe4f5a7f84e6f4cfd2d070d5211b14674b758b2e886a")
	for name, after := range map[string]string{
		"services/outside_network.c": "c050c957d157f3e39bb60e868aa7c324b8c4e90051c8309d6980237c9f482b9b",
		"util/netevent.c":            "f5a973e5360dd56ef0d53f5d897e1a9d2581d59381a703ce7218ae29d287563b",
		"util/netevent.h":            "554bbda444e650231da6a0f6eeade091024d67f13eced612ccf026d7e1d955a6",
	} {
		id := plan.Files[name]
		id.After = serviceDigest(after)
		plan.Files[name] = id
	}
	return append([]byte(nil), callbackPatch...), plan
}
